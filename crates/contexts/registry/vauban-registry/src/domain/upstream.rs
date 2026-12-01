use std::fmt;
use std::str::FromStr;

/// The registry a remote repository proxies, and the path within it the remote covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    registry: String,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not an upstream: a registry host, then an optional path")]
pub struct InvalidUpstream(String);

impl Upstream {
    /// The registry's base URL, scheme included.
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// The upstream repository a request for `below` reaches; `below` is empty for the remote itself.
    pub fn repository_for(&self, below: &str) -> String {
        match (self.path.is_empty(), below.is_empty()) {
            (true, _) => below.to_owned(),
            (false, true) => self.path.clone(),
            (false, false) => format!("{}/{below}", self.path),
        }
    }
}

impl FromStr for Upstream {
    type Err = InvalidUpstream;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidUpstream(text.to_owned());
        let (scheme, rest) = match text.split_once("://") {
            Some((scheme @ ("http" | "https"), rest)) => (scheme, rest),
            Some(_) => return Err(invalid()),
            None => ("https", text),
        };
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let path = path.trim_end_matches('/');
        if host.is_empty()
            || path
                .split('/')
                .any(|segment| segment.is_empty() && !path.is_empty())
        {
            return Err(invalid());
        }
        Ok(Self {
            registry: format!("{scheme}://{host}"),
            path: path.to_owned(),
        })
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.path.is_empty() {
            true => formatter.write_str(&self.registry),
            false => write!(formatter, "{}/{}", self.registry, self.path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(text: &str) -> Upstream {
        text.parse().expect("a valid upstream")
    }

    #[test]
    fn a_bare_host_is_a_whole_registry_over_https() {
        let docker_hub = upstream("registry-1.docker.io");
        assert_eq!(docker_hub.registry(), "https://registry-1.docker.io");
        assert_eq!(docker_hub.repository_for("library/nginx"), "library/nginx");
    }

    #[test]
    fn a_path_narrows_the_registry_to_what_is_below_it() {
        let nexus = upstream("nexus.corp:8443/docker-hosted");
        assert_eq!(nexus.registry(), "https://nexus.corp:8443");
        assert_eq!(nexus.repository_for("team/api"), "docker-hosted/team/api");
    }

    #[test]
    fn a_path_alone_is_one_upstream_repository() {
        let nginx = upstream("registry-1.docker.io/library/nginx");
        assert_eq!(nginx.repository_for(""), "library/nginx");
    }

    #[test]
    fn keeps_an_explicit_scheme() {
        assert_eq!(
            upstream("http://127.0.0.1:5000").registry(),
            "http://127.0.0.1:5000"
        );
    }

    #[test]
    fn reads_back_as_written() {
        assert_eq!(
            upstream("nexus.corp/docker-hosted").to_string(),
            "https://nexus.corp/docker-hosted"
        );
    }

    #[test]
    fn refuses_what_names_no_registry() {
        assert!("".parse::<Upstream>().is_err());
        assert!("/library/nginx".parse::<Upstream>().is_err());
        assert!("ftp://host".parse::<Upstream>().is_err());
        assert!("host//nginx".parse::<Upstream>().is_err());
    }
}
