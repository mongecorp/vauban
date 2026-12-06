//! OSV's published data, downloaded into a mirror bundle so that an online sync and a mirror
//! import of the same vintage read the same bytes.

use std::path::Path;

use tokio::io::AsyncWriteExt;

use crate::application::port::FeedError;

pub struct OsvDownload {
    client: reqwest::Client,
    base: String,
}

impl OsvDownload {
    /// `base` as OSV serves its data, e.g. `https://osv-vulnerabilities.storage.googleapis.com`.
    pub fn new(base: String) -> Self {
        let client = vauban_tls::http_client()
            .build()
            .expect("the TLS configuration is valid");
        Self { client, base }
    }

    /// Writes each feed's `all.zip` under `bundle`, laid out as a mirror bundle is.
    pub async fn into_bundle(&self, feeds: &[String], bundle: &Path) -> Result<(), FeedError> {
        for feed in feeds {
            self.download(feed, bundle)
                .await
                .map_err(|reason| FeedError::Unreadable {
                    feed: feed.clone(),
                    reason,
                })?;
        }
        Ok(())
    }

    async fn download(&self, feed: &str, bundle: &Path) -> Result<(), String> {
        let url = format!("{}/{}/all.zip", self.base, feed.replace(' ', "%20"));
        let mut response = self
            .client
            .get(&url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| error.to_string())?;
        tokio::fs::create_dir_all(bundle.join(feed))
            .await
            .map_err(|error| error.to_string())?;
        let mut file = tokio::fs::File::create(bundle.join(feed).join("all.zip"))
            .await
            .map_err(|error| error.to_string())?;
        while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
            file.write_all(&chunk)
                .await
                .map_err(|error| error.to_string())?;
        }
        file.flush().await.map_err(|error| error.to_string())
    }
}
