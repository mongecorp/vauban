//! The npm registry a remote repository pulls through from, spoken to as npm's own client does.

use std::sync::Arc;

use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::redirect::{Attempt, Policy};
use reqwest::{StatusCode, header};
use serde::de::IgnoredAny;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::upstream::retry_after_seconds;
use crate::application::port::{PackageUpstream, PackageUpstreamError};
use crate::domain::{Upstream, UpstreamPackument};

/// The largest package document read from an upstream.
pub const MAX_UPSTREAM_PACKUMENT_BYTES: usize = 64 * 1024 * 1024;
/// The largest tarball read from an upstream: as large as one a client may publish.
pub const MAX_UPSTREAM_TARBALL_BYTES: usize = 64 * 1024 * 1024;
/// The memory the tarballs being pulled through take together: two of the largest.
const TARBALL_MEMORY: usize = 2 * MAX_UPSTREAM_TARBALL_BYTES;
const MOST_REDIRECTS: usize = 10;
/// The longest a request to an upstream lasts: well within the lease a refresh is claimed for.
const LONGEST_REQUEST: std::time::Duration = std::time::Duration::from_secs(2 * 60);

#[derive(Clone)]
pub struct HttpPackageUpstream {
    client: reqwest::Client,
    tokens: Tokens,
    tarball_memory: Arc<Semaphore>,
}

/// A tarball, and its share of the memory tarballs take, given back once it is dropped.
struct HeldTarball {
    content: Vec<u8>,
    _share: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for HeldTarball {
    fn as_ref(&self) -> &[u8] {
        &self.content
    }
}

impl Default for HttpPackageUpstream {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpPackageUpstream {
    /// Asks every upstream anonymously.
    pub fn new() -> Self {
        Self::with_npmrc("")
    }

    /// Sends each upstream the token an `.npmrc` lists for it.
    pub fn with_npmrc(npmrc: &str) -> Self {
        Self {
            client: vauban_tls::http_client()
                .redirect(Policy::custom(within_the_origin))
                .timeout(LONGEST_REQUEST)
                .build()
                .expect("the TLS configuration builds a client"),
            tokens: Tokens::of(npmrc),
            tarball_memory: Arc::new(Semaphore::new(TARBALL_MEMORY)),
        }
    }

    /// What upstream answers at `url`, still to be read; none when it holds nothing there.
    async fn answer(
        &self,
        url: &str,
        accept: &str,
    ) -> Result<Option<reqwest::Response>, PackageUpstreamError> {
        let mut request = self.client.get(url).header(header::ACCEPT, accept);
        if let Some(token) = self.tokens.for_url(url) {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(unreachable)?;
        let status = response.status();
        let is_limiting = !status.is_success()
            && (response.headers().contains_key(header::RETRY_AFTER)
                || matches!(
                    status,
                    StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
                ));
        if is_limiting {
            let upstream = response.url().origin().ascii_serialization();
            let retry_after = retry_after_seconds(response.headers());
            tracing::warn!(%upstream, %status, retry_after_seconds = ?retry_after, "an upstream is limiting requests");
            return Err(PackageUpstreamError::Limited {
                retry_after: retry_after.map(std::time::Duration::from_secs),
            });
        }
        match status {
            StatusCode::NOT_FOUND => Ok(None),
            status if status.is_success() => Ok(Some(response)),
            status => Err(PackageUpstreamError::Refused(status.as_u16())),
        }
    }
}

impl PackageUpstream for HttpPackageUpstream {
    async fn packument(
        &self,
        upstream: &Upstream,
        package: &str,
    ) -> Result<Option<UpstreamPackument>, PackageUpstreamError> {
        let url = format!(
            "{}/{}",
            upstream.registry(),
            upstream.repository_for(&package.replace('/', "%2f"))
        );
        let Some(answer) = self.answer(&url, "application/json").await? else {
            return Ok(None);
        };
        let body = bounded(answer, MAX_UPSTREAM_PACKUMENT_BYTES).await?;
        serde_json::from_slice::<IgnoredAny>(&body).map_err(unreachable)?;
        Ok(Some(UpstreamPackument::new(body)))
    }

    async fn tarball(
        &self,
        upstream: &Upstream,
        url: &str,
    ) -> Result<Option<Bytes>, PackageUpstreamError> {
        if !upstream.is_origin_of(url) {
            return Err(PackageUpstreamError::ElsewhereServed);
        }
        let Some(answer) = self.answer(url, "*/*").await? else {
            return Ok(None);
        };
        // One of unknown length may turn out as large as any.
        let length = answer
            .content_length()
            .unwrap_or(MAX_UPSTREAM_TARBALL_BYTES as u64);
        if length > MAX_UPSTREAM_TARBALL_BYTES as u64 {
            return Err(PackageUpstreamError::TooLarge);
        }
        let share = self
            .tarball_memory
            .clone()
            .acquire_many_owned(length as u32)
            .await
            .expect("the tarballs' memory is never closed");
        let content = bounded(answer, MAX_UPSTREAM_TARBALL_BYTES).await?;
        Ok(Some(Bytes::from_owner(HeldTarball {
            content,
            _share: share,
        })))
    }
}

/// Follows a redirect only within the origin it was asked of.
fn within_the_origin(attempt: Attempt) -> reqwest::redirect::Action {
    let is_same_origin = attempt
        .previous()
        .first()
        .is_some_and(|asked| asked.origin() == attempt.url().origin());
    if is_same_origin && attempt.previous().len() <= MOST_REDIRECTS {
        attempt.follow()
    } else {
        attempt.stop()
    }
}

async fn bounded(
    response: reqwest::Response,
    bound: usize,
) -> Result<Vec<u8>, PackageUpstreamError> {
    if response
        .content_length()
        .is_some_and(|length| length > bound as u64)
    {
        return Err(PackageUpstreamError::TooLarge);
    }
    let mut body = Vec::with_capacity(response.content_length().unwrap_or_default() as usize);
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(unreachable)?;
        if body.len() + chunk.len() > bound {
            return Err(PackageUpstreamError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    body.shrink_to_fit();
    Ok(body)
}

fn unreachable(error: impl std::error::Error + Send + Sync + 'static) -> PackageUpstreamError {
    PackageUpstreamError::Unreachable(Box::new(error))
}

/// The tokens an `.npmrc` lists, each for the `//host[:port]/path/` it is written under.
#[derive(Clone, Default)]
struct Tokens(Vec<(String, String)>);

impl Tokens {
    fn of(npmrc: &str) -> Self {
        Self(
            npmrc
                .lines()
                .filter_map(|line| line.trim().split_once(":_authToken="))
                .filter(|(prefix, _)| prefix.starts_with("//") && prefix.ends_with('/'))
                .map(|(prefix, token)| (prefix.to_owned(), token.trim().to_owned()))
                .collect(),
        )
    }

    /// The token listed for the longest prefix `url` lies under; none over plain HTTP.
    fn for_url(&self, url: &str) -> Option<&str> {
        let below = url.strip_prefix("https:")?;
        self.0
            .iter()
            .filter(|(prefix, _)| below.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(_, token)| token.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPMRC: &str = "registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=npm_public
//npm.corp:8443/team/:_authToken=npm_team
//npm.corp:8443/:_authToken=npm_corp
";

    fn token(url: &str) -> Option<String> {
        Tokens::of(NPMRC).for_url(url).map(str::to_owned)
    }

    #[test]
    fn sends_the_token_listed_for_the_host_it_asks() {
        assert_eq!(
            token("https://registry.npmjs.org/left-pad"),
            Some("npm_public".to_owned())
        );
    }

    #[test]
    fn sends_the_token_listed_for_the_longest_path_the_url_is_under() {
        assert_eq!(
            token("https://npm.corp:8443/team/left-pad"),
            Some("npm_team".to_owned())
        );
    }

    #[test]
    fn sends_no_token_over_plain_http() {
        assert_eq!(token("http://registry.npmjs.org/left-pad"), None);
    }

    #[test]
    fn sends_no_token_to_a_host_none_is_listed_for() {
        assert_eq!(
            token("https://registry.npmjs.org.evil.example/left-pad"),
            None
        );
    }
}
