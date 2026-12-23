//! The proxy an install goes out through, and the hosts it reaches without it.

use reqwest::{ClientBuilder, NoProxy, Proxy, Url};

#[derive(Debug, Clone)]
pub struct OutboundProxy {
    https: Option<Url>,
    http: Option<Url>,
    exceptions: String,
}

impl OutboundProxy {
    /// Going out through `url` for every scheme, but to the hosts `exceptions` names,
    /// comma-separated, directly.
    pub fn new(url: Url, exceptions: &str) -> Self {
        Self {
            https: Some(url.clone()),
            http: Some(url),
            exceptions: exceptions.to_owned(),
        }
    }

    /// The proxies the environment names, as the HTTP library reads them, warning of a variable
    /// that names none it can reach.
    pub fn from_env() -> Option<Self> {
        let read = Self::read(|name| std::env::var(name).ok());
        for variable in &read.unreadable {
            tracing::warn!(%variable, "a proxy variable names no proxy that can be reached; requests go out without it");
        }
        read.proxy
    }

    /// The proxies `variable` names: `HTTPS_PROXY` for HTTPS and `HTTP_PROXY` for HTTP, each else
    /// `ALL_PROXY`, an address without a scheme reached over HTTP, beside `NO_PROXY`'s exceptions.
    pub fn read(variable: impl Fn(&str) -> Option<String>) -> ReadProxy {
        let mut unreadable = Vec::new();
        let mut proxy_in = |names: [&str; 2]| {
            let (name, value) = names.into_iter().find_map(|name| {
                variable(name)
                    .filter(|value| !value.is_empty())
                    .map(|value| (name, value))
            })?;
            let url = proxy_url(&value);
            if url.is_none() {
                unreadable.push(name.to_owned());
            }
            url
        };
        let all = proxy_in(["ALL_PROXY", "all_proxy"]);
        let https = proxy_in(["HTTPS_PROXY", "https_proxy"]).or_else(|| all.clone());
        let http = proxy_in(["HTTP_PROXY", "http_proxy"]).or(all);
        let exceptions = ["NO_PROXY", "no_proxy"]
            .into_iter()
            .find_map(&variable)
            .unwrap_or_default();
        let proxy = (https.is_some() || http.is_some()).then_some(Self {
            https,
            http,
            exceptions,
        });
        ReadProxy { proxy, unreadable }
    }

    /// Whether `host` is one of the proxies' own.
    pub fn is_proxy(&self, host: &str) -> bool {
        [&self.https, &self.http]
            .into_iter()
            .flatten()
            .filter_map(Url::host_str)
            .any(|proxy| same_host(proxy, host))
    }

    /// `builder` going out through the proxies, or through none.
    pub fn applied(proxy: Option<&Self>, builder: ClientBuilder) -> ClientBuilder {
        let Some(proxy) = proxy else {
            return builder.no_proxy();
        };
        let mut builder = builder.no_proxy();
        let through = [
            (
                proxy.https.as_ref(),
                Proxy::https as fn(Url) -> reqwest::Result<Proxy>,
            ),
            (proxy.http.as_ref(), Proxy::http),
        ];
        for (url, scheme) in through {
            let Some(url) = url else { continue };
            let proxied = scheme(url.clone())
                .expect("a proxy URL that parsed is one reqwest takes")
                .no_proxy(NoProxy::from_string(&proxy.exceptions));
            builder = builder.proxy(proxied);
        }
        builder
    }
}

/// The proxies the variables name, and the variables that name none that can be reached.
pub struct ReadProxy {
    pub proxy: Option<OutboundProxy>,
    pub unreadable: Vec<String>,
}

/// The proxy `value` names, over HTTP when it names no scheme; none for one reached otherwise.
fn proxy_url(value: &str) -> Option<Url> {
    let value = match value.contains("://") {
        true => value.to_owned(),
        false => format!("http://{value}"),
    };
    let url: Url = value.parse().ok()?;
    let is_reachable = matches!(url.scheme(), "http" | "https") && url.host_str().is_some();
    is_reachable.then_some(url)
}

fn same_host(one: &str, other: &str) -> bool {
    one.trim_end_matches('.')
        .eq_ignore_ascii_case(other.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn read(variables: &[(&str, &str)]) -> ReadProxy {
        let variables: HashMap<String, String> = variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        OutboundProxy::read(|name| variables.get(name).cloned())
    }

    #[test]
    fn reaches_a_proxy_named_without_a_scheme_over_http() {
        let proxy = read(&[("HTTPS_PROXY", "proxy.corp:3128")]).proxy;

        assert_eq!(
            proxy.and_then(|proxy| proxy.https).map(String::from),
            Some("http://proxy.corp:3128/".to_owned())
        );
    }

    #[test]
    fn goes_out_through_the_proxy_all_proxy_names_for_every_scheme() {
        let proxy = read(&[("ALL_PROXY", "http://proxy.corp:3128")])
            .proxy
            .expect("a proxy");

        assert_eq!(
            [proxy.https, proxy.http].map(|url| url.map(String::from)),
            [
                Some("http://proxy.corp:3128/".to_owned()),
                Some("http://proxy.corp:3128/".to_owned())
            ]
        );
    }

    #[test]
    fn names_a_variable_that_names_no_proxy_it_can_reach_and_goes_out_without_it() {
        let read = read(&[("HTTPS_PROXY", "ftp://robot:hunter2@proxy.corp")]);

        assert_eq!(
            (read.proxy.is_none(), read.unreadable),
            (true, vec!["HTTPS_PROXY".to_owned()])
        );
    }

    #[test]
    fn knows_its_own_host_whatever_its_case_or_a_final_dot() {
        let proxy = read(&[("HTTPS_PROXY", "http://proxy.corp:3128")])
            .proxy
            .expect("a proxy");

        assert!(proxy.is_proxy("PROXY.corp.") && proxy.is_proxy("proxy.corp"));
    }
}
