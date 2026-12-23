//! A Maven repository at `/maven/<repository>`, its files addressed by Maven's repository layout.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use vauban_identity_contract::{
    BasicCredentials, BasicSignIn, Caller, Identity, IdentityError, PrincipalId,
};
use vauban_public_origin::{PublicOrigin, TrustedProxies};

use super::maven_deploy::deploy;
use super::maven_download::download;
use crate::application::addressed_maven;
use crate::application::port::{MavenDeployments, MavenDownloads, MavenRepositories};

pub const PREFIX: &str = "/maven";

/// The methods a Maven repository answers.
const ANSWERED: &str = "GET, HEAD, PUT";

/// What the protocol answers from: who a token names, the Maven repositories they may read, and
/// where files are deployed and downloaded.
pub struct Maven<I, B, R, D, L> {
    identity: I,
    basic: B,
    repositories: R,
    deployments: D,
    downloads: L,
    proxies: TrustedProxies,
    /// Where the install is reached, as the denial a refusal names is addressed.
    origin: PublicOrigin,
}

impl<I, B, R, D, L> Maven<I, B, R, D, L> {
    pub fn new(identity: I, basic: B, repositories: R, deployments: D, downloads: L) -> Self {
        Self {
            identity,
            basic,
            repositories,
            deployments,
            downloads,
            proxies: TrustedProxies::default(),
            origin: PublicOrigin::default(),
        }
    }

    /// Reads the client's address through `proxies`, for refusals to be counted per client.
    pub fn behind(self, proxies: TrustedProxies) -> Self {
        Self { proxies, ..self }
    }

    /// The same protocol, addressing a refusal's denial where `origin` says the install is reached.
    pub fn reached_through(self, origin: PublicOrigin) -> Self {
        Self { origin, ..self }
    }
}

type Shared<I, B, R, D, L> = Arc<Maven<I, B, R, D, L>>;

pub fn router<I, B, R, D, L>(maven: Maven<I, B, R, D, L>) -> Router
where
    I: Identity + 'static,
    B: BasicCredentials + 'static,
    R: MavenRepositories + 'static,
    D: MavenDeployments + 'static,
    L: MavenDownloads + 'static,
{
    Router::new()
        .route("/maven/{*path}", any(answer::<I, B, R, D, L>))
        .with_state(Arc::new(maven))
}

async fn answer<
    I: Identity,
    B: BasicCredentials,
    R: MavenRepositories,
    D: MavenDeployments,
    L: MavenDownloads,
>(
    State(maven): State<Shared<I, B, R, D, L>>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    method: Method,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(path): Path<String>,
    body: Body,
) -> Response {
    if ![Method::GET, Method::HEAD, Method::PUT].contains(&method) {
        return not_allowed();
    }
    let client = peer.map_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED), |ConnectInfo(peer)| {
        maven.proxies.client(peer.ip(), &headers)
    });
    let caller = match caller(&maven.identity, &maven.basic, &headers, client).await {
        Ok(Presented::Caller(caller)) => caller,
        Ok(Presented::Refused) => return unauthorized(),
        Ok(Presented::Throttled(wait)) => return throttled(wait),
        Err(error) => {
            tracing::error!(%error, "identity failed a Maven request");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable");
        }
    };
    let addressed = match addressed_maven(&maven.repositories, &caller, &path).await {
        Ok(addressed) => addressed,
        Err(error) => {
            tracing::error!(%error, "the Maven repositories failed a request");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable");
        }
    };
    let Some(addressed) = addressed else {
        return match caller.principal() == PrincipalId::ANONYMOUS {
            true => unauthorized(),
            false => not_found(),
        };
    };
    if has_encoded_slash(uri.path()) {
        return malformed();
    }
    if method == Method::PUT {
        return deploy(
            &maven.deployments,
            &caller,
            &addressed.repository,
            addressed.request,
            body,
        )
        .await;
    }
    download(
        &maven.downloads,
        &caller,
        &addressed.repository,
        addressed.request,
        method == Method::HEAD,
        &maven.origin,
    )
    .await
}

pub(super) fn malformed() -> Response {
    plain(
        StatusCode::BAD_REQUEST,
        "Not a path of Maven's repository layout",
    )
}

/// What a request's credentials come to.
enum Presented {
    Caller(Caller),
    Refused,
    Throttled(Duration),
}

/// The caller a request's credentials name: a bearer token, or a name and a Vauban token sent as
/// Basic credentials from `client`; anonymous without any.
async fn caller(
    identity: &impl Identity,
    basic: &impl BasicCredentials,
    headers: &HeaderMap,
    client: IpAddr,
) -> Result<Presented, IdentityError> {
    let Some(authorization) = headers.get(header::AUTHORIZATION) else {
        return Ok(Presented::Caller(Caller::anonymous()));
    };
    let authorization = authorization.to_str().unwrap_or_default();
    let (scheme, credentials) = authorization.split_once(' ').unwrap_or_default();
    if scheme.eq_ignore_ascii_case("Bearer") {
        let resolved = identity.resolve(credentials).await?;
        return Ok(resolved.map_or(Presented::Refused, Presented::Caller));
    }
    let basic_credentials = scheme
        .eq_ignore_ascii_case("Basic")
        .then(|| decoded(credentials))
        .flatten();
    let Some((name, token)) = basic_credentials else {
        return Ok(Presented::Refused);
    };
    Ok(match basic.sign_in(&name, &token, client).await? {
        BasicSignIn::Caller(caller) => Presented::Caller(caller),
        BasicSignIn::Refused => Presented::Refused,
        BasicSignIn::Throttled(wait) => Presented::Throttled(wait),
    })
}

/// The name and the secret Basic credentials carry.
fn decoded(encoded: &str) -> Option<(String, String)> {
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (name, secret) = decoded.split_once(':')?;
    Some((name.to_owned(), secret.to_owned()))
}

/// Whether a segment hides a `/` the decoded path would split it at.
fn has_encoded_slash(raw: &str) -> bool {
    raw.to_ascii_lowercase().contains("%2f")
}

pub(super) fn plain(status: StatusCode, message: &str) -> Response {
    (status, format!("{message}\n")).into_response()
}

pub(super) fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "Not found")
}

/// Challenges for Basic credentials first, which Maven and Gradle answer, then for a bearer.
pub(super) fn unauthorized() -> Response {
    let mut response = plain(StatusCode::UNAUTHORIZED, "Unauthorized");
    let headers = response.headers_mut();
    headers.append(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Vauban\""),
    );
    headers.append(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn throttled(wait: Duration) -> Response {
    let mut response = plain(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts; wait before trying again",
    );
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

fn not_allowed() -> Response {
    let mut response = plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(ANSWERED));
    response
}
