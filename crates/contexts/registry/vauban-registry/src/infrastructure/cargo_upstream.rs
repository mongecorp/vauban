//! The Cargo registry a remote repository pulls through from, read over its sparse index.

use std::time::Duration;

use bytes::Bytes;
use reqwest::{Response, StatusCode, Url, header};
use serde::Deserialize;
use vauban_ecosystem::contract::CrateName;
use vauban_memory_budget::MemoryBudget;

use super::held_bytes::read_within;
use super::npm_upstream::{bounded, limited, unreachable};
use super::outbound_proxy::OutboundProxy;
use super::upstream::{LONGEST_CONNECTING, LONGEST_SILENCE, clients, elsewhere, may_follow};
use crate::application::port::{CrateUpstream, IndexFile, IndexRead, PackageUpstreamError};
use crate::domain::{ListedCrate, Upstream};

/// The largest index file read from an upstream.
const MAX_INDEX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// The largest `.crate` read from an upstream: well above the largest crates.io takes.
const MAX_CRATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const LONGEST_REQUEST: Duration = Duration::from_secs(2 * 60);

#[derive(Clone)]
pub struct HttpCrateUpstream {
    /// Asks the upstream itself, following a redirect only within its origin.
    client: reqwest::Client,
    /// Asks another origin its index or a redirect names, only at a public address.
    elsewhere: reqwest::Client,
    proxy: Option<OutboundProxy>,
    memory: MemoryBudget,
}

/// An index's `config.json`, as far as a crate's address depends on it.
#[derive(Deserialize)]
struct Config {
    dl: String,
}

impl Default for HttpCrateUpstream {
    fn default() -> Self {
        let proxy = OutboundProxy::from_env();
        let (client, elsewhere) = clients(LONGEST_CONNECTING, LONGEST_SILENCE, proxy.as_ref());
        Self {
            client,
            elsewhere,
            proxy,
            memory: MemoryBudget::of_this_container(),
        }
    }
}

impl HttpCrateUpstream {
    /// Takes the memory what it reads is held in from `memory`.
    pub fn within(self, memory: MemoryBudget) -> Self {
        Self { memory, ..self }
    }

    /// Where the index of `upstream` says its crates are.
    async fn downloads(&self, upstream: &Upstream) -> Result<String, PackageUpstreamError> {
        let url = below(upstream, "config.json");
        let response = self
            .client
            .get(url)
            .timeout(LONGEST_REQUEST)
            .send()
            .await
            .map_err(unreachable)?;
        let response = found(response)?.ok_or(PackageUpstreamError::Refused(404))?;
        let config = bounded(response, MAX_CONFIG_BYTES).await?;
        let config: Config = serde_json::from_slice(&config).map_err(unreachable)?;
        Ok(config.dl)
    }

    /// What answers at `url`, within the origin of `upstream` or at a public address elsewhere.
    async fn downloaded(
        &self,
        upstream: &Upstream,
        url: Url,
    ) -> Result<Response, PackageUpstreamError> {
        let mut url = url;
        if upstream.is_origin_of(url.as_str()) {
            let response = self
                .client
                .get(url)
                .timeout(LONGEST_REQUEST)
                .send()
                .await
                .map_err(unreachable)?;
            let Some(location) = elsewhere(&response) else {
                return Ok(response);
            };
            url = location;
        }
        if !may_follow(&url, self.proxy.as_ref()) {
            return Err(PackageUpstreamError::PrivatelyServed);
        }
        self.elsewhere
            .get(url)
            .timeout(LONGEST_REQUEST)
            .send()
            .await
            .map_err(unreachable)
    }
}

impl CrateUpstream for HttpCrateUpstream {
    async fn index_file(
        &self,
        upstream: &Upstream,
        crate_name: &CrateName,
        held: Option<&str>,
    ) -> Result<IndexRead, PackageUpstreamError> {
        let url = below(upstream, &crate_name.index_path());
        let mut request = self.client.get(url).timeout(LONGEST_REQUEST);
        if let Some(held) = held {
            request = request.header(header::IF_NONE_MATCH, held);
        }
        let response = request.send().await.map_err(unreachable)?;
        if let Some(limited) = limited(&response) {
            return Err(limited);
        }
        match response.status() {
            StatusCode::NOT_MODIFIED => Ok(IndexRead::Unchanged),
            StatusCode::NOT_FOUND
            | StatusCode::GONE
            | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS => Ok(IndexRead::Unknown),
            status if status.is_success() => {
                let entity_tag = response
                    .headers()
                    .get(header::ETAG)
                    .and_then(|tag| tag.to_str().ok())
                    .map(str::to_owned);
                let content = read_within(&self.memory, response, MAX_INDEX_FILE_BYTES).await?;
                Ok(IndexRead::Read(IndexFile {
                    content,
                    entity_tag,
                }))
            }
            status => Err(PackageUpstreamError::Refused(status.as_u16())),
        }
    }
    async fn crate_file(
        &self,
        upstream: &Upstream,
        listed: &ListedCrate,
    ) -> Result<Option<Bytes>, PackageUpstreamError> {
        let address = address_of(listed, &self.downloads(upstream).await?);
        let url = Url::parse(&address).map_err(unreachable)?;
        let Some(response) = found(self.downloaded(upstream, url).await?)? else {
            return Ok(None);
        };
        let content = read_within(&self.memory, response, MAX_CRATE_BYTES).await?;
        Ok(Some(content))
    }
}

fn below(upstream: &Upstream, path: &str) -> String {
    format!("{}/{}", upstream.registry(), upstream.repository_for(path))
}

/// The `response` whose body is what was asked for; none when nothing is there.
fn found(response: Response) -> Result<Option<Response>, PackageUpstreamError> {
    if let Some(limited) = limited(&response) {
        return Err(limited);
    }
    match response.status() {
        StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS => {
            Ok(None)
        }
        status if status.is_success() => Ok(Some(response)),
        status => Err(PackageUpstreamError::Refused(status.as_u16())),
    }
}

/// Where the `.crate` of `listed` is, by the `dl` of its index: its markers replaced, or the path
/// Cargo adds to one that has none.
fn address_of(listed: &ListedCrate, dl: &str) -> String {
    let (name, version) = (&listed.name, &listed.version);
    let prefix = prefix_of(name);
    let markers = [
        ("{crate}", name.as_str()),
        ("{version}", version),
        ("{prefix}", &prefix),
        ("{lowerprefix}", &prefix.to_lowercase()),
        ("{sha256-checksum}", &listed.checksum),
    ];
    if !markers.iter().any(|(marker, _)| dl.contains(marker)) {
        return format!("{dl}/{name}/{version}/download");
    }
    markers.iter().fold(dl.to_owned(), |dl, (marker, value)| {
        dl.replace(marker, value)
    })
}

/// The directories an index files `name` in, its case kept.
fn prefix_of(name: &str) -> String {
    match name.len() {
        length @ (1 | 2) => length.to_string(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(name: &str, dl: &str) -> String {
        let line = format!(r#"{{"name":"{name}","vers":"1.0.0","cksum":"aa"}}"#);
        let listed = ListedCrate::listed_in(line.as_bytes(), name, "1.0.0").expect("a line");
        address_of(&listed, dl)
    }

    #[test]
    fn a_crate_is_below_a_dl_without_markers_by_its_name_and_version() {
        assert_eq!(
            address("Inflector", "https://static.crates.io/crates"),
            "https://static.crates.io/crates/Inflector/1.0.0/download"
        );
    }

    #[test]
    fn a_crate_is_where_the_markers_of_a_dl_put_it() {
        let dl = "https://crates.corp/{prefix}/{lowerprefix}/{crate}-{version}.crate?sum={sha256-checksum}";

        assert_eq!(
            ["Inflector", "Syn", "cc"].map(|name| address(name, dl)),
            [
                "https://crates.corp/In/fl/in/fl/Inflector-1.0.0.crate?sum=aa",
                "https://crates.corp/3/S/3/s/Syn-1.0.0.crate?sum=aa",
                "https://crates.corp/2/2/cc-1.0.0.crate?sum=aa",
            ]
        );
    }
}
