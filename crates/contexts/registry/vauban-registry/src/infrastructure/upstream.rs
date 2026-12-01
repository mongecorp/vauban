//! The upstream registry a remote repository pulls through from, spoken to as an OCI client.

use futures_util::TryStreamExt;
use tokio_util::io::StreamReader;
use vauban_storage::contract::{Blob, Digest};

use crate::domain::Upstream;

/// The manifest types a pull-through accepts, in the order a client would ask for them.
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json";

#[derive(Clone, Default)]
pub struct HttpUpstream {
    client: reqwest::Client,
}

/// A manifest as the upstream served it.
pub struct UpstreamManifest {
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("the upstream is unreachable: {0}")]
    Unreachable(#[from] reqwest::Error),
    #[error("the upstream refused the request with {0}")]
    Refused(reqwest::StatusCode),
}

impl HttpUpstream {
    pub fn new() -> Self {
        Self::default()
    }

    /// The manifest `reference` names below `repository`, or none when the upstream does not hold it.
    pub async fn manifest(
        &self,
        upstream: &Upstream,
        repository: &str,
        reference: &str,
    ) -> Result<Option<UpstreamManifest>, UpstreamError> {
        let url = format!(
            "{}/v2/{repository}/manifests/{reference}",
            upstream.registry()
        );
        let response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, MANIFEST_TYPES)
            .send()
            .await?;
        let Some(response) = held(response)? else {
            return Ok(None);
        };
        let media_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = response.bytes().await?.to_vec();
        Ok(Some(UpstreamManifest { media_type, bytes }))
    }

    /// The digest the upstream's `tag` points at now, as its `Docker-Content-Digest` says.
    pub async fn tagged(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>, UpstreamError> {
        let url = format!("{}/v2/{repository}/manifests/{tag}", upstream.registry());
        let response = self
            .client
            .head(url)
            .header(reqwest::header::ACCEPT, MANIFEST_TYPES)
            .send()
            .await?;
        let Some(response) = held(response)? else {
            return Ok(None);
        };
        Ok(response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .and_then(|digest| digest.parse().ok()))
    }

    /// The blob `digest` below `repository`, streamed, or none when the upstream does not hold it.
    pub async fn blob(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &Digest,
    ) -> Result<Option<Blob>, UpstreamError> {
        let url = format!("{}/v2/{repository}/blobs/{digest}", upstream.registry());
        let Some(response) = held(self.client.get(url).send().await?)? else {
            return Ok(None);
        };
        let size = response.content_length().unwrap_or_default();
        let stream = response.bytes_stream().map_err(std::io::Error::other);
        Ok(Some(Blob {
            size,
            content: Box::pin(StreamReader::new(stream)),
        }))
    }
}

fn held(response: reqwest::Response) -> Result<Option<reqwest::Response>, UpstreamError> {
    match response.status() {
        status if status.is_success() => Ok(Some(response)),
        reqwest::StatusCode::NOT_FOUND => Ok(None),
        status => Err(UpstreamError::Refused(status)),
    }
}
