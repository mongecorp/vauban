use std::fmt;
use std::str::FromStr;

/// The registry a remote repository proxies, and the path within it the remote covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    registry: String,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an upstream is a registry host, then an optional path")]
pub struct InvalidUpstream;

impl Upstream {
    /// The registry's base URL, scheme included.
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// The upstream as a reader sees it, without the credentials an address kept may state.
    pub fn shown(&self) -> String {
        let kept = self.to_string();
        if !states_credentials(&kept) {
            return kept;
        }
        let Some((scheme, address)) = kept.split_once("://") else {
            return kept;
        };
        let opens_a_segment = |at: usize| address[..at].ends_with('/');
        let end = address
            .rmatch_indices('@')
            .map(|(at, _)| at)
            .find(|&at| !opens_a_segment(at))
            .or_else(|| address.find('@'));
        match end {
            Some(end) => format!("{scheme}://{}", &address[end + 1..]),
            None => kept,
        }
    }

    /// Whether `url` is served by this upstream's own scheme, host and port.
    pub fn is_origin_of(&self, url: &str) -> bool {
        url.strip_prefix(&self.registry)
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The upstream that covers what lies below this one at `path`.
    pub fn below(&self, path: &str) -> Self {
        Self {
            registry: self.registry.clone(),
            path: joined(&self.path, path),
        }
    }

    /// The upstream repository a request for `below` reaches; `below` is empty for the remote itself.
    pub fn repository_for(&self, below: &str) -> String {
        let repository = joined(&self.path, below);
        match self.is_docker_hub() && !repository.contains('/') {
            true => format!("library/{repository}"),
            false => repository,
        }
    }

    /// Docker Hub serves its official images only under `library/`, though clients omit it.
    fn is_docker_hub(&self) -> bool {
        matches!(
            self.registry.as_str(),
            "https://registry-1.docker.io" | "https://docker.io" | "https://index.docker.io"
        )
    }
}

/// Whether `address` holds an `@` that opens no npm scope in its path, or a port that is no
/// number, which is the start of a password.
pub(super) fn states_credentials(address: &str) -> bool {
    let address = address
        .split_once("://")
        .map_or(address, |(_, address)| address);
    let (host, path) = address.split_once('/').unwrap_or((address, ""));
    let after_ipv6 = host.rsplit_once(']').map_or(host, |(_, rest)| rest);
    let is_host = !host.contains('@')
        && after_ipv6
            .split_once(':')
            .is_none_or(|(_, port)| port.bytes().all(|digit| digit.is_ascii_digit()));
    !is_host
        || path
            .split('/')
            .any(|segment| segment.rfind('@').is_some_and(|index| index > 0))
}

fn joined(path: &str, below: &str) -> String {
    match (path.is_empty(), below.is_empty()) {
        (true, _) => below.to_owned(),
        (false, true) => path.to_owned(),
        (false, false) => format!("{path}/{below}"),
    }
}

impl FromStr for Upstream {
    type Err = InvalidUpstream;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (scheme, rest) = match text.split_once("://") {
            Some((scheme @ ("http" | "https"), rest)) => (scheme, rest),
            Some(_) => return Err(InvalidUpstream),
            None => ("https", text),
        };
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let path = path.trim_end_matches('/');
        if host.is_empty()
            || path
                .split('/')
                .any(|segment| segment.is_empty() && !path.is_empty())
        {
            return Err(InvalidUpstream);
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
    fn is_shown_without_the_credentials_its_address_states() {
        assert_eq!(
            [
                "https://robot:hunter2@nexus.corp:8443/docker-hosted",
                "http://robot@nexus.corp",
                "https://robot:hun/ter2@nexus.corp",
                "https://nexus.corp/docker-hosted",
                "https://nexus.corp/npm/@acme",
                "https://robot:hunter2@nexus.corp/npm/@acme",
                "https://robot:hunter2/@nexus.corp",
            ]
            .map(|text| upstream(text).shown()),
            [
                "https://nexus.corp:8443/docker-hosted",
                "http://nexus.corp",
                "https://nexus.corp",
                "https://nexus.corp/docker-hosted",
                "https://nexus.corp/npm/@acme",
                "https://nexus.corp/npm/@acme",
                "https://nexus.corp",
            ]
        );
    }

    #[test]
    fn an_upstream_below_another_extends_its_path() {
        let docker_hub = upstream("registry-1.docker.io");
        assert_eq!(
            docker_hub.below("library/nginx").repository_for(""),
            "library/nginx"
        );
        let nexus = upstream("nexus.corp/docker-hosted");
        assert_eq!(
            nexus.below("team/api").to_string(),
            "https://nexus.corp/docker-hosted/team/api"
        );
    }

    #[test]
    fn docker_hub_names_its_official_images_under_library() {
        assert_eq!(
            upstream("registry-1.docker.io").repository_for("nginx"),
            "library/nginx"
        );
        assert_eq!(
            upstream("registry-1.docker.io/nginx").repository_for(""),
            "library/nginx"
        );
        assert_eq!(upstream("nexus.corp").repository_for("nginx"), "nginx");
    }

    #[test]
    fn a_refusal_does_not_repeat_the_address() {
        let refused = "ftp://robot:hunter2@nexus.corp"
            .parse::<Upstream>()
            .expect_err("an upstream is reached over http or https");

        assert!(!refused.to_string().contains("nexus"), "{refused}");
    }

    #[test]
    fn refuses_what_names_no_registry() {
        assert!("".parse::<Upstream>().is_err());
        assert!("/library/nginx".parse::<Upstream>().is_err());
        assert!("ftp://host".parse::<Upstream>().is_err());
        assert!("host//nginx".parse::<Upstream>().is_err());
    }

    #[test]
    fn serves_from_its_own_origin_what_lies_under_its_registry() {
        let npm = upstream("registry.npmjs.org");

        assert!(npm.is_origin_of("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"));
    }

    #[test]
    fn does_not_serve_from_its_origin_what_another_host_port_or_scheme_serves() {
        let npm = upstream("registry.npmjs.org");

        assert_eq!(
            [
                "https://registry.npmjs.org.evil.example/left-pad.tgz",
                "https://registry.npmjs.org:8443/left-pad.tgz",
                "http://registry.npmjs.org/left-pad.tgz",
                "https://169.254.169.254/latest/meta-data",
            ]
            .map(|url| npm.is_origin_of(url)),
            [false; 4]
        );
    }
}
