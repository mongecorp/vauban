use std::fmt;
use std::str::FromStr;

use webauthn_rs::prelude::Url;

use super::InvalidPublicUrl;

/// Where a registry client logs in to this install: its public URL's host, and its port when
/// the URL names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHost {
    host: String,
    origin: String,
}

impl FromStr for RegistryHost {
    type Err = InvalidPublicUrl;

    fn from_str(public_url: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(public_url).map_err(|_| InvalidPublicUrl::Url)?;
        let host = url.host_str().ok_or(InvalidPublicUrl::Host)?;
        let host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        Ok(Self {
            origin: format!("{}://{host}", url.scheme()),
            host,
        })
    }
}

impl RegistryHost {
    /// The public URL's scheme, host and port, which every client address starts with.
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

impl fmt::Display for RegistryHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(public_url: &str) -> String {
        public_url
            .parse::<RegistryHost>()
            .expect("a public URL")
            .to_string()
    }

    #[test]
    fn a_client_logs_in_to_the_public_url_s_host() {
        assert_eq!(host("https://vauban.example/"), "vauban.example");
    }

    #[test]
    fn a_port_the_public_url_names_is_kept() {
        assert_eq!(
            host("https://vauban.example:8443/ui"),
            "vauban.example:8443"
        );
    }

    #[test]
    fn a_public_url_that_is_not_a_url_names_no_registry() {
        assert!("vauban.example".parse::<RegistryHost>().is_err());
    }
}
