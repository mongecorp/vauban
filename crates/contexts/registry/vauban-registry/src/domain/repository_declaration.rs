use std::str::FromStr;

use super::{InvalidRepositoryName, InvalidUpstream, RepositoryName, Upstream};

/// A repository as configuration declares it: `name` for a local one, `name=upstream` for a remote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryDeclaration {
    pub name: RepositoryName,
    pub upstream: Option<Upstream>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDeclaration {
    #[error(transparent)]
    Name(#[from] InvalidRepositoryName),
    #[error(transparent)]
    Upstream(#[from] InvalidUpstream),
}

impl FromStr for RepositoryDeclaration {
    type Err = InvalidDeclaration;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, upstream) = match text.split_once('=') {
            Some((name, upstream)) => (name, Some(upstream.parse()?)),
            None => (text, None),
        };
        Ok(Self {
            name: name.parse()?,
            upstream,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_alone_declares_a_local_repository() {
        let declared: RepositoryDeclaration = "team/app".parse().unwrap();
        assert_eq!(declared.name.to_string(), "team/app");
        assert_eq!(declared.upstream, None);
    }

    #[test]
    fn a_name_and_an_upstream_declare_a_remote_repository() {
        let declared: RepositoryDeclaration = "dockerhub=registry-1.docker.io".parse().unwrap();
        assert_eq!(declared.name.to_string(), "dockerhub");
        assert_eq!(
            declared.upstream.map(|upstream| upstream.to_string()),
            Some("https://registry-1.docker.io".to_owned())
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
}
