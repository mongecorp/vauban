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

    /// The proxies `HTTPS_PROXY` and `HTTP_PROXY` name, each for its scheme, beside the exceptions
    /// `NO_PROXY` names; none when neither names a URL.
    pub fn from_env() -> Option<Self> {
        let https = url_in(&["HTTPS_PROXY", "https_proxy"]);
        let http = url_in(&["HTTP_PROXY", "http_proxy"]);
        if https.is_none() && http.is_none() {
            return None;
        }
        let exceptions = ["NO_PROXY", "no_proxy"]
            .iter()
            .find_map(|name| std::env::var(name).ok())
            .unwrap_or_default();
        Some(Self {
            https,
            http,
            exceptions,
        })
    }

    /// Whether `host` is one of the proxies' own.
    pub fn is_proxy(&self, host: &str) -> bool {
        [&self.https, &self.http]
            .into_iter()
            .flatten()
            .any(|url| url.host_str() == Some(host))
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

fn url_in(names: &[&str]) -> Option<Url> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok()?.parse().ok())
}
