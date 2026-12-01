use std::str::FromStr;

use super::{
    InvalidRepositoryName, InvalidUpstream, RepositoryName, RepositoryRules, UnknownRule, Upstream,
};

/// A repository as configuration declares it: `name` for a local one, `name=upstream` for a
/// remote, `name=[member+member]` for a virtual one, each followed by `;rule`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryDeclaration {
    pub name: RepositoryName,
    pub kind: DeclaredKind,
    pub rules: RepositoryRules,
    /// Whether anyone may read it without a credential; a grant, not a rule the registry keeps.
    pub is_anonymous_readable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredKind {
    Local,
    Remote(Upstream),
    Virtual(Vec<RepositoryName>),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDeclaration {
    #[error(transparent)]
    Name(#[from] InvalidRepositoryName),
    #[error(transparent)]
    Upstream(#[from] InvalidUpstream),
    #[error("a virtual repository groups at least one member")]
    EmptyGroup,
    #[error(transparent)]
    Rule(#[from] UnknownRule),
}

const ANONYMOUS_READ: &str = "anonymous-read";

impl FromStr for RepositoryDeclaration {
    type Err = InvalidDeclaration;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (repository, rules) = text.split_once(';').unwrap_or((text, ""));
        let (name, kind) = match repository.split_once('=') {
            Some((name, declared)) => (name, declared.parse()?),
            None => (repository, DeclaredKind::Local),
        };
        let (anonymous_read, kept): (Vec<_>, Vec<_>) =
            rules.split(';').partition(|rule| *rule == ANONYMOUS_READ);
        Ok(Self {
            name: name.parse()?,
            kind,
            rules: kept.join(";").parse()?,
            is_anonymous_readable: !anonymous_read.is_empty(),
        })
    }
}

impl FromStr for DeclaredKind {
    type Err = InvalidDeclaration;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let Some(group) = text
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
        else {
            return Ok(Self::Remote(text.parse()?));
        };
        if group.is_empty() {
            return Err(InvalidDeclaration::EmptyGroup);
        }
        let members = group.split('+').map(str::parse).collect::<Result<_, _>>()?;
        Ok(Self::Virtual(members))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(text: &str) -> RepositoryDeclaration {
        text.parse().unwrap()
    }

    #[test]
    fn a_name_alone_declares_a_local_repository() {
        let declared = declared("team/app");
        assert_eq!(declared.name.to_string(), "team/app");
        assert_eq!(declared.kind, DeclaredKind::Local);
    }

    #[test]
    fn a_name_and_an_upstream_declare_a_remote_repository() {
        let declared = declared("dockerhub=registry-1.docker.io");
        assert_eq!(declared.name.to_string(), "dockerhub");
        assert_eq!(
            declared.kind,
            DeclaredKind::Remote("https://registry-1.docker.io".parse().unwrap())
        );
    }

    #[test]
    fn a_name_and_a_bracketed_group_declare_a_virtual_repository_over_its_members_in_order() {
        let declared = declared("docker=[dockerhub+team]");
        assert_eq!(declared.name.to_string(), "docker");
        assert_eq!(
            declared.kind,
            DeclaredKind::Virtual(vec!["dockerhub".parse().unwrap(), "team".parse().unwrap()])
        );
    }

    #[test]
    fn rules_follow_the_repository_after_a_semicolon() {
        assert!(declared("releases;immutable").rules.is_immutable);
        let remote = declared("dockerhub=registry-1.docker.io;immutable");
        assert!(remote.rules.is_immutable);
        assert_eq!(
            remote.kind,
            DeclaredKind::Remote("https://registry-1.docker.io".parse().unwrap())
        );
        assert!(!declared("team/app").rules.is_immutable);
    }

    #[test]
    fn anonymous_read_is_declared_among_the_rules_and_off_unless_it_is() {
        let public = declared("public/app;anonymous-read;immutable");
        assert!(public.is_anonymous_readable);
        assert!(public.rules.is_immutable);
        assert!(!declared("team/app;immutable").is_anonymous_readable);
    }

    #[test]
    fn refuses_a_rule_it_does_not_know() {
        assert_eq!(
            "releases;frozen".parse::<RepositoryDeclaration>(),
            Err(InvalidDeclaration::Rule(UnknownRule("frozen".to_owned())))
        );
    }

    #[test]
    fn refuses_an_invalid_name_or_upstream() {
        assert!(
            "Bad=registry-1.docker.io"
                .parse::<RepositoryDeclaration>()
                .is_err()
        );
        assert!("dockerhub=".parse::<RepositoryDeclaration>().is_err());
    }

    #[test]
    fn refuses_a_group_without_members_or_with_an_invalid_one() {
        assert_eq!(
            "docker=[]".parse::<RepositoryDeclaration>(),
            Err(InvalidDeclaration::EmptyGroup)
        );
        assert!("docker=[team+]".parse::<RepositoryDeclaration>().is_err());
    }
}
