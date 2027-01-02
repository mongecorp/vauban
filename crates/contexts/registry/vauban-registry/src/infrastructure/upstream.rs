//! The upstream registry a remote repository pulls through from, spoken to as an OCI client.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::TryStreamExt;
use tokio_util::io::StreamReader;
use vauban_storage::contract::{Blob, Digest};

use crate::application::port::{MavenUpstream, MavenUpstreamError, TagUpstream, TagUpstreamError};
use crate::contract::OCI_MANIFEST_TYPES;
use sha2::{Digest as _, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{Action, Attempt, Policy};

use super::outbound_proxy::OutboundProxy;
use super::paced::{Pace, paced};
use super::public_address::is_public;
use crate::domain::{LARGEST_MANIFEST, TagName, Upstream};

/// The most of a token service's answer read: a token, with room to spare.
const LARGEST_TOKEN_ANSWER: usize = 64 * 1024;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

const MOST_REDIRECTS: usize = 10;

pub(super) const LONGEST_CONNECTING: Duration = Duration::from_secs(10);
/// How long an upstream may send nothing; a download that goes on has no limit.
pub(super) const LONGEST_SILENCE: Duration = Duration::from_secs(30);
/// The slowest a blob may come: past it, a download goes on for as long as it takes.
const SLOWEST_PACE: Pace = Pace {
    least: 1024,
    every: Duration::from_secs(30),
};

#[derive(Clone)]
pub struct HttpUpstream {
    /// Asks the upstream itself, following a redirect only within its origin.
    client: reqwest::Client,
    /// Follows a redirect to another origin, only to a public address.
    elsewhere: reqwest::Client,
    /// User and password per registry host, from a Docker `config.json`.
    credentials: HashMap<String, (String, String)>,
    connecting: Duration,
    silence: Duration,
    proxy: Option<OutboundProxy>,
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
    #[error("the upstream is rate limiting")]
    RateLimited { retry_after: Option<String> },
    #[error("the upstream served a manifest larger than one may be")]
    ManifestTooLarge,
    #[error("the upstream's token service answered at greater length than a token takes")]
    TokenAnswerTooLarge,
    #[error("the upstream names a token realm over plain HTTP")]
    InsecureRealm,
    #[error("the upstream names a token realm at an address that is not public")]
    RealmRefused,
    #[error("the upstream redirects to an address that is not public")]
    RedirectRefused,
}

#[derive(Debug, thiserror::Error)]
pub enum DockerConfigError {
    #[error("the Docker config is not JSON: {0}")]
    NotJson(#[from] serde_json::Error),
    #[error("the Docker config's credentials for {registry} are not user:password in base64")]
    Credentials { registry: String },
}

impl Default for HttpUpstream {
    fn default() -> Self {
        let proxy = OutboundProxy::from_env();
        let (client, elsewhere) = clients(LONGEST_CONNECTING, LONGEST_SILENCE, proxy.as_ref());
        Self {
            client,
            elsewhere,
            credentials: HashMap::new(),
            connecting: LONGEST_CONNECTING,
            silence: LONGEST_SILENCE,
            proxy,
        }
    }
}

/// The clients that ask the upstream itself, and wherever it redirects.
pub(super) fn clients(
    connecting: Duration,
    silence: Duration,
    proxy: Option<&OutboundProxy>,
) -> (reqwest::Client, reqwest::Client) {
    let proxy = proxy.cloned();
    let bounded = || {
        OutboundProxy::applied(proxy.as_ref(), vauban_tls::http_client())
            .connect_timeout(connecting)
            .read_timeout(silence)
    };
    let client = bounded()
        .redirect(Policy::custom(within_the_origin))
        .build()
        .expect("a client over Vauban's TLS builds");
    let elsewhere = bounded()
        .dns_resolver(Arc::new(PublicAddresses {
            proxy: proxy.clone(),
        }))
        .redirect(Policy::custom({
            let proxy = proxy.clone();
            move |attempt| to_public_addresses(attempt, proxy.as_ref())
        }))
        .build()
        .expect("a client over Vauban's TLS builds");
    (client, elsewhere)
}

impl HttpUpstream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives up on an upstream it cannot connect to within `connecting`, or that sends nothing for
    /// `silence`.
    pub fn giving_up_after(self, connecting: Duration, silence: Duration) -> Self {
        let (client, elsewhere) = clients(connecting, silence, self.proxy.as_ref());
        Self {
            client,
            elsewhere,
            connecting,
            silence,
            ..self
        }
    }

    /// Goes out through `proxy`, or through none.
    pub fn through(self, proxy: Option<OutboundProxy>) -> Self {
        let (client, elsewhere) = clients(self.connecting, self.silence, proxy.as_ref());
        Self {
            client,
            elsewhere,
            proxy,
            ..self
        }
    }

    /// Signs in to upstreams with the credentials a Docker `config.json` holds for their host.
    pub fn with_docker_config(json: &str) -> Result<Self, DockerConfigError> {
        let config: serde_json::Value = serde_json::from_str(json)?;
        let auths = config["auths"].as_object().cloned().unwrap_or_default();
        let mut credentials = HashMap::new();
        for (registry, entry) in auths {
            let registry = host_of(&registry);
            let Some(read) = credentials_in(&entry) else {
                return Err(DockerConfigError::Credentials { registry });
            };
            credentials.insert(registry, read);
        }
        Ok(Self {
            credentials,
            ..Self::default()
        })
    }

    /// Sends a request, signing in once if the upstream challenges it, as Docker clients do.
    async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::Response, UpstreamError> {
        let request = |authorization: Option<&str>| {
            let mut request = self.client.request(method.clone(), url);
            if let Some(accept) = accept {
                request = request.header(reqwest::header::ACCEPT, accept);
            }
            if let Some(authorization) = authorization {
                request = request.header(reqwest::header::AUTHORIZATION, authorization);
            }
            request
        };
        let first = request(None).send().await?;
        if first.status() != reqwest::StatusCode::UNAUTHORIZED {
            return self.followed(first, &method, accept).await;
        }
        let challenge = first
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let Some(authorization) = self.answer(url, challenge.as_deref()).await? else {
            return Ok(first);
        };
        let answered = request(Some(&authorization)).send().await?;
        self.followed(answered, &method, accept).await
    }

    /// The response a redirect to another origin leads to, asked only at a public address;
    /// any other response as it is.
    async fn followed(
        &self,
        response: reqwest::Response,
        method: &reqwest::Method,
        accept: Option<&str>,
    ) -> Result<reqwest::Response, UpstreamError> {
        let Some(location) = elsewhere(&response) else {
            return Ok(response);
        };
        let upstream = response.url().clone();
        if !may_follow(&location, self.proxy.as_ref()) {
            tracing::warn!(%upstream, %location, "an upstream redirect to a non-public address is not followed");
            return Err(UpstreamError::RedirectRefused);
        }
        let request = self.redirected(method, &location, accept);
        request.send().await.map_err(|error| {
            tracing::warn!(%upstream, %location, %error, "an upstream redirect is not followed");
            UpstreamError::Unreachable(error)
        })
    }

    /// The request a redirect to another origin leads to: never signed in, whatever is kept for
    /// either host.
    fn redirected(
        &self,
        method: &reqwest::Method,
        location: &Url,
        accept: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let mut request = self.elsewhere.request(method.clone(), location.clone());
        if let Some(accept) = accept {
            request = request.header(reqwest::header::ACCEPT, accept);
        }
        request
    }

    /// The `Authorization` that answers a `WWW-Authenticate` challenge, if one can be given.
    async fn answer(
        &self,
        url: &str,
        challenge: Option<&str>,
    ) -> Result<Option<String>, UpstreamError> {
        let Some(challenge) = challenge else {
            return Ok(None);
        };
        let Some(parameters) = challenge.strip_prefix("Bearer ") else {
            return Ok(self
                .basic_for(url)
                .filter(|_| challenge.starts_with("Basic")));
        };
        let parameters = parameters_of(parameters);
        let Some(realm) = parameters.get("realm") else {
            return Ok(None);
        };
        let Ok(realm) = realm.parse::<Url>() else {
            tracing::warn!(upstream = %url, realm, "a token realm is not a valid URL");
            return Err(UpstreamError::RealmRefused);
        };
        let Some(realm_authority) = realm_authority(&realm) else {
            tracing::warn!(upstream = %url, %realm, "a token realm names no host or carries credentials");
            return Err(UpstreamError::RealmRefused);
        };
        if is_downgraded(url, &realm) {
            return Err(UpstreamError::InsecureRealm);
        }
        let basic = self.basic_for_host(&realm_authority);
        let query: Vec<(&str, &str)> = ["service", "scope"]
            .into_iter()
            .filter_map(|key| parameters.get(key).map(|value| (key, value.as_str())))
            .collect();
        let client = self.client_for_token(url, &realm, &realm_authority).await?;
        let mut request = client.get(realm.clone()).query(&query);
        if let Some(basic) = &basic {
            request = request.header(reqwest::header::AUTHORIZATION, basic);
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            return Err(UpstreamError::Refused(response.status()));
        }
        let answer = read_at_most(response, LARGEST_TOKEN_ANSWER)
            .await?
            .ok_or(UpstreamError::TokenAnswerTooLarge)?;
        let granted: serde_json::Value = serde_json::from_slice(&answer).unwrap_or_default();
        let token = granted["token"]
            .as_str()
            .or(granted["access_token"].as_str());
        Ok(token.map(|token| format!("Bearer {token}")))
    }

    /// The client that asks `realm` for a token: at a public address only, unless the upstream at
    /// `url` is itself on a private one, or the operator named the realm's host.
    async fn client_for_token(
        &self,
        url: &str,
        realm: &Url,
        realm_authority: &str,
    ) -> Result<&reqwest::Client, UpstreamError> {
        let upstream_authority = url.parse::<Url>().ok().and_then(|url| authority_of(&url));
        let is_named = upstream_authority.as_deref() == Some(realm_authority)
            || self.credentials_for_host(realm_authority).is_some();
        if is_named || is_private(url).await {
            return Ok(&self.client);
        }
        if !may_follow(realm, self.proxy.as_ref()) {
            tracing::warn!(upstream = %url, %realm, "a token realm at a non-public address is not asked");
            return Err(UpstreamError::RealmRefused);
        }
        Ok(&self.elsewhere)
    }

    /// The `Basic` authorization kept for the host `url` names, and for no other.
    fn basic_for(&self, url: &str) -> Option<String> {
        self.basic_for_host(&host_of(url))
    }

    /// The `Basic` authorization kept for `host`, and for no other.
    fn basic_for_host(&self, host: &str) -> Option<String> {
        self.credentials_for_host(host).map(|(user, password)| {
            format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
        })
    }

    fn credentials_for_host(&self, host: &str) -> Option<&(String, String)> {
        self.credentials.get(host).or_else(|| match host {
            "registry-1.docker.io" | "auth.docker.io" => self.credentials.get("index.docker.io"),
            _ => None,
        })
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
            .send(
                reqwest::Method::GET,
                &url,
                Some(&OCI_MANIFEST_TYPES.join(", ")),
            )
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
        let bytes = read_at_most(response, LARGEST_MANIFEST)
            .await?
            .ok_or(UpstreamError::ManifestTooLarge)?;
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
            .send(
                reqwest::Method::HEAD,
                &url,
                Some(&OCI_MANIFEST_TYPES.join(", ")),
            )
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

    /// The digest the upstream's `tag` points at now: as its `Docker-Content-Digest` says, else
    /// that of the manifest it serves.
    pub async fn points_to(
        &self,
        upstream: &Upstream,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>, UpstreamError> {
        let url = format!("{}/v2/{repository}/manifests/{tag}", upstream.registry());
        let response = self
            .send(
                reqwest::Method::HEAD,
                &url,
                Some(&OCI_MANIFEST_TYPES.join(", ")),
            )
            .await?;
        let Some(response) = held(response)? else {
            return Ok(None);
        };
        let named = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .and_then(|digest| digest.parse().ok());
        if named.is_some() {
            return Ok(named);
        }
        let served = self.manifest(upstream, repository, tag).await?;
        Ok(served.map(|manifest| digest_of(&manifest.bytes)))
    }

    /// What the upstream lists as attached to `subject`, as an index; none when it has no referrers
    /// API.
    pub async fn referrers(
        &self,
        upstream: &Upstream,
        repository: &str,
        subject: &Digest,
    ) -> Result<Option<Vec<u8>>, UpstreamError> {
        let url = format!(
            "{}/v2/{repository}/referrers/{subject}",
            upstream.registry()
        );
        let response = self
            .send(reqwest::Method::GET, &url, Some(OCI_INDEX))
            .await?;
        if is_unknown_api(response.status()) {
            return Ok(None);
        }
        let Some(response) = held(response)? else {
            return Ok(None);
        };
        read_at_most(response, LARGEST_MANIFEST)
            .await?
            .map(Some)
            .ok_or(UpstreamError::ManifestTooLarge)
    }

    /// The file at `path` below `upstream`, streamed, or none when the upstream does not hold it.
    pub async fn maven_file(
        &self,
        upstream: &Upstream,
        path: &str,
    ) -> Result<Option<Blob>, UpstreamError> {
        let url = format!("{}/{}", upstream.registry(), upstream.repository_for(path));
        let Some(response) = held(self.send(reqwest::Method::GET, &url, None).await?)? else {
            return Ok(None);
        };
        let size = response.content_length().unwrap_or_default();
        let stream = response.bytes_stream().map_err(std::io::Error::other);
        let stream = Box::pin(paced(stream, SLOWEST_PACE));
        Ok(Some(Blob {
            size,
            content: Box::pin(StreamReader::new(stream)),
        }))
    }

    /// The blob `digest` below `repository`, streamed, or none when the upstream does not hold it.
    pub async fn blob(
        &self,
        upstream: &Upstream,
        repository: &str,
        digest: &Digest,
    ) -> Result<Option<Blob>, UpstreamError> {
        let url = format!("{}/v2/{repository}/blobs/{digest}", upstream.registry());
        let Some(response) = held(self.send(reqwest::Method::GET, &url, None).await?)? else {
            return Ok(None);
        };
        let size = response.content_length().unwrap_or_default();
        let stream = response.bytes_stream().map_err(std::io::Error::other);
        let stream = Box::pin(paced(stream, SLOWEST_PACE));
        Ok(Some(Blob {
            size,
            content: Box::pin(StreamReader::new(stream)),
        }))
    }
}

/// The body of `response`, or none once it runs past `limit` bytes.
async fn read_at_most(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Option<Vec<u8>>, UpstreamError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// The longest wait an upstream's `Retry-After` is taken for.
const LONGEST_RETRY_AFTER: u64 = 7 * 24 * 60 * 60;

/// How many seconds an upstream's `Retry-After` asks to wait, given as seconds or as an HTTP date,
/// at most a week; none when it says neither.
pub(super) fn retry_after_seconds(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let said = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let seconds = match said.parse::<u64>() {
        Ok(seconds) => seconds,
        Err(_) => {
            let at = httpdate::parse_http_date(said).ok()?;
            at.duration_since(std::time::SystemTime::now())
                .map_or(0, |wait| wait.as_secs())
        }
    };
    Some(seconds.min(LONGEST_RETRY_AFTER))
}

/// Whether an upstream answers so to an endpoint it does not have.
fn is_unknown_api(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::BAD_REQUEST
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
            | reqwest::StatusCode::NOT_IMPLEMENTED
    )
}

fn held(response: reqwest::Response) -> Result<Option<reqwest::Response>, UpstreamError> {
    let status = response.status();
    if status.is_success() {
        return Ok(Some(response));
    }
    let retry_after = retry_after_seconds(response.headers());
    let is_limiting = response
        .headers()
        .contains_key(reqwest::header::RETRY_AFTER)
        || matches!(
            status,
            reqwest::StatusCode::TOO_MANY_REQUESTS | reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
    if is_limiting {
        let upstream = response.url().origin().ascii_serialization();
        tracing::warn!(%upstream, %status, retry_after_seconds = ?retry_after, "an upstream is limiting requests");
        return Err(UpstreamError::RateLimited {
            retry_after: retry_after.map(|seconds| seconds.to_string()),
        });
    }
    match status {
        reqwest::StatusCode::NOT_FOUND => Ok(None),
        status => Err(UpstreamError::Refused(status)),
    }
}

/// The host and port a registry URL or Docker config key names, without scheme or path.
fn host_of(registry: &str) -> String {
    let without_scheme = registry
        .split_once("://")
        .map_or(registry, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_owned()
}

/// The host and port a URL names, as the client that fetches it resolves them, `host[:port]`;
/// none when it names no host.
fn authority_of(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// The host and port a token `realm` names, read as the client resolves them; none when it
/// names no host or carries credentials, which a token realm never does.
fn realm_authority(realm: &Url) -> Option<String> {
    if !realm.username().is_empty() || realm.password().is_some() {
        return None;
    }
    authority_of(realm)
}

/// Whether `realm` is reached over plain HTTP although the upstream at `url` is not; an upstream
/// that is not a valid URL is treated as secure, so a plain-HTTP realm beside it is still refused.
fn is_downgraded(url: &str, realm: &Url) -> bool {
    let upstream_is_secure = url
        .parse::<Url>()
        .map(|url| url.scheme() != "http")
        .unwrap_or(true);
    realm.scheme() == "http" && upstream_is_secure
}

fn credentials_in(entry: &serde_json::Value) -> Option<(String, String)> {
    if let (Some(user), Some(password)) = (entry["username"].as_str(), entry["password"].as_str()) {
        return Some((user.to_owned(), password.to_owned()));
    }
    let decoded = BASE64.decode(entry["auth"].as_str()?).ok()?;
    let (user, password) = str::from_utf8(&decoded).ok()?.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// The `key="value"` pairs of a challenge.
fn parameters_of(challenge: &str) -> HashMap<String, String> {
    let mut parameters = HashMap::new();
    let mut rest = challenge.trim();
    while let Some((key, after)) = rest.split_once('=') {
        let key = key.trim().trim_start_matches(',').trim().to_owned();
        let (value, remainder) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => after.split_once(',').unwrap_or((after, "")),
        };
        parameters.insert(key, value.to_owned());
        rest = remainder.trim_start_matches(',').trim();
    }
    parameters
}

impl MavenUpstream for HttpUpstream {
    async fn file(
        &self,
        upstream: &Upstream,
        path: &str,
    ) -> Result<Option<Blob>, MavenUpstreamError> {
        self.maven_file(upstream, path)
            .await
            .map_err(|error| match error {
                UpstreamError::RateLimited { retry_after } => MavenUpstreamError::Limited {
                    retry_after: retry_after
                        .and_then(|seconds| seconds.parse().ok())
                        .map(Duration::from_secs),
                },
                failed => MavenUpstreamError::Failed(Box::new(failed)),
            })
    }
}

impl TagUpstream for HttpUpstream {
    async fn points_to(
        &self,
        upstream: &Upstream,
        tag: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        let repository = upstream.repository_for("");
        HttpUpstream::points_to(self, upstream, &repository, &tag.to_string())
            .await
            .map_err(|error| match error {
                UpstreamError::RateLimited { retry_after } => TagUpstreamError::Limited {
                    retry_after: retry_after
                        .and_then(|seconds| seconds.parse().ok())
                        .map(Duration::from_secs),
                },
                failed => TagUpstreamError::Failed(Box::new(failed)),
            })
    }
}

/// The digest of `bytes`, as a registry names a manifest.
fn digest_of(bytes: &[u8]) -> Digest {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
        .parse()
        .expect("a sha256 of 64 hex digits is a digest")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retry_after(value: &str) -> Option<u64> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::RETRY_AFTER,
            value.parse().expect("a header"),
        );
        retry_after_seconds(&headers)
    }

    #[test]
    fn reads_a_retry_after_given_in_seconds() {
        assert_eq!(retry_after("80698"), Some(80698));
    }

    #[test]
    fn reads_a_retry_after_given_as_an_http_date() {
        let in_an_hour = std::time::SystemTime::now() + Duration::from_secs(3600);
        let seconds = retry_after(&httpdate::fmt_http_date(in_an_hour)).expect("a wait");
        assert!((3590..=3600).contains(&seconds), "{seconds}");
    }

    #[test]
    fn takes_a_retry_after_for_a_week_at_most() {
        assert_eq!(retry_after("99999999999"), Some(LONGEST_RETRY_AFTER));
    }

    #[test]
    fn reads_no_wait_from_a_retry_after_that_is_neither() {
        assert_eq!(retry_after("soon<script>"), None);
    }

    #[test]
    fn names_the_registry_whose_credentials_it_cannot_read() {
        let auth = |held: &str| serde_json::json!({ "auth": BASE64.encode(held) });
        for unreadable in [
            auth("no colon"),
            serde_json::json!({ "auth": "*" }),
            serde_json::json!({}),
        ] {
            let config = serde_json::json!({
                "auths": { "https://ghcr.io/v2/": auth("user:password"), "quay.io": unreadable }
            });

            let refused = HttpUpstream::with_docker_config(&config.to_string()).err();

            assert_eq!(
                refused.map(|error| error.to_string()).as_deref(),
                Some("the Docker config's credentials for quay.io are not user:password in base64")
            );
        }
    }

    #[test]
    fn a_registry_is_its_host_and_port_whatever_its_url_holds() {
        assert_eq!(
            host_of("https://robot:s3cret@quay.example:5000/v2/"),
            "quay.example:5000"
        );
    }

    #[test]
    fn reads_a_crafted_token_realm_as_the_client_resolves_its_host() {
        let crafted: Url = "https://evil.example?@auth.docker.io/token"
            .parse()
            .unwrap();
        assert_eq!(realm_authority(&crafted).as_deref(), Some("evil.example"));
    }

    #[test]
    fn refuses_a_token_realm_that_carries_credentials() {
        let realm: Url = "https://robot:s3cret@auth.docker.io/token".parse().unwrap();
        assert_eq!(realm_authority(&realm), None);
    }

    #[test]
    fn holds_no_other_host_s_credentials_for_a_crafted_token_realm() {
        let config = r#"{"auths":{"https://index.docker.io/v1/":{"auth":"cm9ib3Q6czNjcmV0"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        let crafted: Url = "https://evil.example?@auth.docker.io/token"
            .parse()
            .unwrap();
        let authority = realm_authority(&crafted).expect("a host");
        assert_eq!(upstream.credentials_for_host(&authority), None);
    }

    #[test]
    fn reads_a_plain_http_token_realm_as_insecure_whatever_the_scheme_s_case() {
        let realm: Url = "HTTP://169.254.169.254/token".parse().unwrap();
        assert!(is_downgraded("https://upstream.example/v2/", &realm));
    }

    #[test]
    fn sends_no_credentials_where_its_upstream_redirects_to_another_origin() {
        let config = r#"{"auths":{"repo.example":{"username":"robot","password":"s3cret"},"objects.example":{"username":"robot","password":"s3cret"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        let location: Url = "https://objects.example/app-1.0.jar".parse().unwrap();

        let request = upstream
            .redirected(&reqwest::Method::GET, &location, None)
            .build()
            .unwrap();

        assert!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
    }

    #[test]
    fn reads_the_parameters_of_a_bearer_challenge() {
        let parameters = parameters_of(
            r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull""#,
        );
        assert_eq!(parameters["realm"], "https://auth.docker.io/token");
        assert_eq!(parameters["service"], "registry.docker.io");
        assert_eq!(parameters["scope"], "repository:library/nginx:pull");
    }

    #[test]
    fn finds_docker_hub_credentials_under_the_key_docker_login_writes() {
        let config = r#"{"auths":{"https://index.docker.io/v1/":{"auth":"cm9ib3Q6czNjcmV0"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        assert_eq!(
            upstream.credentials_for_host(&host_of(
                "https://registry-1.docker.io/v2/library/nginx/manifests/latest"
            )),
            Some(&("robot".to_owned(), "s3cret".to_owned()))
        );
    }

    #[tokio::test]
    async fn refuses_a_token_realm_over_plain_http_for_an_upstream_over_https() {
        let config = r#"{"auths":{"registry.example":{"username":"robot","password":"s3cret"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        let answered = upstream
            .answer(
                "https://registry.example/v2/library/nginx/manifests/latest",
                Some(r#"Bearer realm="http://registry.example/token",service="registry""#),
            )
            .await;
        assert!(matches!(answered, Err(UpstreamError::InsecureRealm)));
    }

    #[test]
    fn signs_in_at_docker_hub_s_token_service_with_its_login() {
        let config = r#"{"auths":{"https://index.docker.io/v1/":{"auth":"cm9ib3Q6czNjcmV0"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        assert_eq!(
            upstream.credentials_for_host(&host_of("https://auth.docker.io/token")),
            Some(&("robot".to_owned(), "s3cret".to_owned()))
        );
    }

    #[test]
    fn reads_credentials_given_as_a_username_and_a_password() {
        let config = r#"{"auths":{"nexus.corp:8443":{"username":"robot","password":"s3cret"}}}"#;
        let upstream = HttpUpstream::with_docker_config(config).unwrap();
        assert!(
            upstream
                .credentials_for_host(&host_of("https://nexus.corp:8443/v2/"))
                .is_some()
        );
    }
}

/// Follows a redirect only within the origin it was asked of.
fn within_the_origin(attempt: Attempt) -> Action {
    let is_same_origin = attempt
        .previous()
        .last()
        .is_some_and(|asked| asked.origin() == attempt.url().origin());
    if is_same_origin && attempt.previous().len() <= MOST_REDIRECTS {
        attempt.follow()
    } else {
        attempt.stop()
    }
}

/// Follows a redirect from another origin on only to a name or a public address.
fn to_public_addresses(attempt: Attempt, proxy: Option<&OutboundProxy>) -> Action {
    if may_follow(attempt.url(), proxy) && attempt.previous().len() <= MOST_REDIRECTS {
        attempt.follow()
    } else {
        attempt.stop()
    }
}

/// Where a redirect to another origin than the one asked leads; none for any other response.
pub(super) fn elsewhere(response: &reqwest::Response) -> Option<Url> {
    if !response.status().is_redirection() {
        return None;
    }
    let location = response.headers().get(reqwest::header::LOCATION)?;
    let location = response.url().join(location.to_str().ok()?).ok()?;
    (location.origin() != response.url().origin()).then_some(location)
}

/// A name, resolved to public addresses only when it is asked, or a public address; never the
/// proxy's own host.
pub(super) fn may_follow(url: &Url, proxy: Option<&OutboundProxy>) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if proxy.is_some_and(|proxy| proxy.is_proxy(host)) {
        return false;
    }
    match host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        Ok(address) => is_public(address),
        Err(_) => true,
    }
}

/// Whether the host `url` names has an address that is not public.
async fn is_private(url: &str) -> bool {
    let Ok(url) = url.parse::<Url>() else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    tokio::net::lookup_host((host, 0))
        .await
        .is_ok_and(|mut addresses| addresses.any(|address| !is_public(address.ip())))
}

/// Resolves a name to its public addresses only; none of them is an error.
struct PublicAddresses {
    /// Whose own host is resolved to whatever addresses it has.
    proxy: Option<OutboundProxy>,
}

#[derive(Debug, thiserror::Error)]
#[error("`{0}` resolves to no public address")]
struct NoPublicAddress(String);

impl Resolve for PublicAddresses {
    fn resolve(&self, name: Name) -> Resolving {
        let is_proxy = self
            .proxy
            .as_ref()
            .is_some_and(|proxy| proxy.is_proxy(name.as_str()));
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let public: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_proxy || is_public(address.ip()))
                .collect();
            if public.is_empty() {
                return Err(Box::new(NoPublicAddress(host)) as _);
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}
