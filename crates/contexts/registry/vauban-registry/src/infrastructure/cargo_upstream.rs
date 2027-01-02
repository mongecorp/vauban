//! The Cargo registry a remote repository pulls through from, read over its sparse index.

use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{StatusCode, header};
use vauban_ecosystem::contract::CrateName;
use vauban_memory_budget::MemoryBudget;

use super::held_bytes::read_within;
use super::npm_upstream::{limited, unreachable, within_the_origin};
use crate::application::port::{CrateUpstream, IndexFile, IndexRead, PackageUpstreamError};
use crate::domain::Upstream;

/// The largest index file read from an upstream.
const MAX_INDEX_FILE_BYTES: usize = 64 * 1024 * 1024;
const LONGEST_REQUEST: Duration = Duration::from_secs(2 * 60);

#[derive(Clone)]
pub struct HttpCrateUpstream {
    client: reqwest::Client,
    memory: MemoryBudget,
}

impl Default for HttpCrateUpstream {
    fn default() -> Self {
        Self {
            client: vauban_tls::http_client()
                .redirect(Policy::custom(within_the_origin))
                .timeout(LONGEST_REQUEST)
                .build()
                .expect("the TLS configuration builds a client"),
            memory: MemoryBudget::of_this_container(),
        }
    }
}

impl HttpCrateUpstream {
    /// Takes the memory what it reads is held in from `memory`.
    pub fn within(self, memory: MemoryBudget) -> Self {
        Self { memory, ..self }
    }
}

impl CrateUpstream for HttpCrateUpstream {
    async fn index_file(
        &self,
        upstream: &Upstream,
        crate_name: &CrateName,
        held: Option<&str>,
    ) -> Result<IndexRead, PackageUpstreamError> {
        let url = format!(
            "{}/{}",
            upstream.registry(),
            upstream.repository_for(&crate_name.index_path())
        );
        let mut request = self.client.get(url);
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
}
