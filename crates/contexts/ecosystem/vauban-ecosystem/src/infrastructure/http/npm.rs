//! The npm registry protocol at `/npm/<repository>`, as the npm client speaks it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::json;
use tokio_util::io::ReaderStream;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId, PrincipalNames};
use vauban_memory_budget::{BodyRefused, MemoryBudget, ShareRefused};
use vauban_public_origin::PublicOrigin;
use vauban_telemetry::RefusedOnPurpose;

use super::compressed_json::{CompressedJson, HeldJson};
use super::npm_audit::audit;
use super::packument_turns::{AskedPackument, PackumentTurns};
use crate::application::addressed;
use crate::application::port::{
    DeprecateRefused, NpmAdvisories, NpmPackages, NpmPackagesUnavailable, NpmRepositories,
    NpmRepository, NpmTarball, PublishRefused, TagRefused,
};
use crate::domain::{
    Deprecation, InvalidPublication, PackageName, Publication, TagName, abbreviated_packument,
    packument, tarball_version,
};

pub const PREFIX: &str = "/npm";

/// The largest publication accepted: a 64 MiB tarball in base64, with its metadata.
pub const MAX_PUBLICATION_BYTES: usize = 64 * 1024 * 1024 / 3 * 4 + 1024 * 1024;

const PING: &str = "-/ping";

/// What `npm audit` asks: the advisories affecting the versions it names.
const BULK_ADVISORIES: &str = "-/npm/v1/security/advisories/bulk";

/// What `npm whoami` asks.
const WHOAMI: &str = "-/whoami";

/// The packument npm's installers ask for: only what installing a version needs.
const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

const JSON: &str = "application/json";

/// The tag every package has, which npm never lets be removed.
const LATEST: &str = "latest";

/// The largest dist-tag request body accepted: a version, as a JSON string.
const MAX_TAG_BYTES: usize = 1024;

/// Where npm writes a package's revision: `npm unpublish` removing it, a version or a tarball, and
/// `npm owner` changing its maintainers.
const REVISION: &str = "/-rev/";

/// Where `npm owner` looks up the user it adds or removes, before it writes a revision.
const USER: &str = "-/user/org.couchdb.user:";

/// Why npm changes no published package here, whether by a revision or by its owners.
const IMMUTABLE: &str = "this registry changes no published package through a revision: a \
                         published version is immutable, and access is granted by declaration, \
                         not by npm owner";

/// What the protocol answers from: who a token names, the npm repositories they may read, and
/// where what they publish is kept.
pub struct Npm<I, N, R, P, A> {
    identity: I,
    /// What each principal is called now, as `npm whoami` answers it.
    names: N,
    repositories: R,
    packages: P,
    /// What `npm audit` is answered from.
    advisories: A,
    /// Where a client reached this install, as the tarballs it is pointed at are addressed.
    origin: PublicOrigin,
    packument_turns: PackumentTurns<Assembled>,
    memory: MemoryBudget,
}

impl<I, N, R, P, A> Npm<I, N, R, P, A> {
    pub fn new(identity: I, names: N, repositories: R, packages: P, advisories: A) -> Self {
        Self {
            identity,
            names,
            repositories,
            packages,
            advisories,
            origin: PublicOrigin::default(),
            packument_turns: PackumentTurns::default(),
            memory: MemoryBudget::of_this_container(),
        }
    }

    /// The same protocol, pointing tarballs where `origin` says the client reached it.
    pub fn reached_through(self, origin: PublicOrigin) -> Self {
        Self { origin, ..self }
    }

    /// The same protocol, holding what clients send it within `memory`.
    pub fn within(self, memory: MemoryBudget) -> Self {
        Self { memory, ..self }
    }
}

/// The protocol, as each request shares it.
type Shared<I, N, R, P, A> = Arc<Npm<I, N, R, P, A>>;

pub fn router<I, N, R, P, A>(npm: Npm<I, N, R, P, A>) -> Router
where
    I: Identity + 'static,
    N: PrincipalNames + 'static,
    R: NpmRepositories + 'static,
    P: NpmPackages + 'static,
    A: NpmAdvisories + 'static,
{
    Router::new()
        .route("/npm/{*path}", any(answer::<I, N, R, P, A>))
        .with_state(Arc::new(npm))
}

async fn answer<
    I: Identity,
    N: PrincipalNames,
    R: NpmRepositories,
    P: NpmPackages,
    A: NpmAdvisories,
>(
    State(npm): State<Shared<I, N, R, P, A>>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    method: Method,
    headers: HeaderMap,
    Path(path): Path<String>,
    body: Body,
) -> Response {
    if method == Method::GET && is_asking(&path, PING) {
        return Json(json!({})).into_response();
    }
    if method == Method::GET && is_user_lookup(&path) {
        return error(StatusCode::METHOD_NOT_ALLOWED, IMMUTABLE);
    }
    let caller = match caller(&npm.identity, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return unauthorized(),
        Err(error) => {
            tracing::error!(%error, "identity failed an npm request");
            return unavailable();
        }
    };
    if is_asking(&path, WHOAMI) {
        return whoami(&npm.names, &caller).await;
    }
    let addressed = match addressed(&npm.repositories, &caller, &path).await {
        Ok(addressed) => addressed,
        Err(error) => {
            tracing::error!(%error, "the npm repositories failed a request");
            return unavailable();
        }
    };
    let Some(addressed) = addressed else {
        return match is_anonymous(&caller) {
            true => unauthorized(),
            false => not_found(),
        };
    };
    if method == Method::POST && addressed.request == BULK_ADVISORIES {
        return audit(&npm.advisories, &npm.memory, &headers, body).await;
    }
    if is_revision_write(&method, addressed.request) {
        return error(StatusCode::METHOD_NOT_ALLOWED, IMMUTABLE);
    }
    if (method == Method::GET || method == Method::HEAD)
        && let Some((package, version)) = tarball_request(addressed.request)
    {
        let asked = Download {
            caller: &caller,
            repository: &addressed.repository,
            package: &package,
            version,
        };
        return match method {
            Method::HEAD => head(&npm.packages, asked, &npm.origin).await,
            _ => download(&npm.packages, asked, &npm.origin).await,
        };
    }
    if let Some((package, tag)) = dist_tags_request(addressed.request) {
        let asked = TagRequest {
            caller: &caller,
            repository: &addressed.repository,
            package: &package,
            tag,
        };
        return dist_tags(&npm.packages, asked, method, body).await;
    }
    let Ok(package) = addressed.request.parse::<PackageName>() else {
        return not_found();
    };
    match method {
        Method::PUT => {
            match npm
                .repositories
                .writable(&caller, &addressed.repository.name)
                .await
            {
                Ok(true) => {
                    let sent = Sent {
                        body,
                        memory: &npm.memory,
                    };
                    publish(&npm.packages, &caller, &addressed.repository, package, sent).await
                }
                Ok(false) if is_anonymous(&caller) => unauthorized(),
                Ok(false) => error(
                    StatusCode::FORBIDDEN,
                    "the caller may not publish to the repository",
                ),
                Err(error) => {
                    tracing::error!(%error, "the npm repositories failed a write check");
                    unavailable()
                }
            }
        }
        Method::GET => {
            let peer = peer.ok().map(|ConnectInfo(peer)| peer.ip());
            let tarballs = format!(
                "{}{PREFIX}/{}",
                npm.origin.reached_by(peer, &headers),
                addressed.repository.name
            );
            let asked = Asked {
                caller: &caller,
                repository: &addressed.repository,
                package: &package,
                headers: &headers,
            };
            serve_packument(
                &npm.packages,
                &npm.packument_turns,
                &npm.memory,
                asked,
                tarballs,
            )
            .await
        }
        _ => not_found(),
    }
}

/// A body a client sends, and the memory it is held within.
struct Sent<'a> {
    body: Body,
    memory: &'a MemoryBudget,
}

/// What a publication of `size` bytes takes: the document, and its tarball decoded from base64.
fn publishing(size: usize) -> usize {
    size / 4 * 7
}

pub(super) fn body_refused(refused: &BodyRefused, too_large: &str) -> Response {
    match refused {
        BodyRefused::Unreadable(_) => error(StatusCode::PAYLOAD_TOO_LARGE, too_large),
        BodyRefused::OverBudget(refused) => no_memory_left(refused),
    }
}

fn no_memory_left(refused: &ShareRefused) -> Response {
    tracing::warn!(%refused, "an npm request found no memory left");
    unavailable()
}

/// Keeps the version a publication carries, once its tarball matches its integrity.
async fn publish(
    packages: &impl NpmPackages,
    caller: &Caller,
    repository: &NpmRepository,
    package: PackageName,
    sent: Sent<'_>,
) -> Response {
    let held = sent
        .memory
        .hold(sent.body, MAX_PUBLICATION_BYTES, publishing);
    let document = match held.await {
        Ok(document) => document,
        Err(refused) => return body_refused(&refused, "The publication is too large"),
    };
    let publication = match Publication::read(&package.to_string(), &document) {
        Ok(publication) => publication,
        Err(InvalidPublication::Deprecation) => {
            return deprecate(packages, caller, repository, &package, &document).await;
        }
        Err(invalid) => return error(StatusCode::BAD_REQUEST, &invalid.to_string()),
    };
    if let Err(invalid) = package.for_publication() {
        return error(StatusCode::BAD_REQUEST, &invalid.to_string());
    }
    let version = publication.version.clone();
    match packages.publish(caller, repository, publication).await {
        Ok(()) => (StatusCode::CREATED, Json(json!({}))).into_response(),
        Err(PublishRefused::NotPermitted) if is_anonymous(caller) => unauthorized(),
        Err(PublishRefused::VersionTaken) => error(
            StatusCode::FORBIDDEN,
            &format!("You cannot publish over the previously published versions: {version}."),
        ),
        Err(refused @ PublishRefused::NotLocal) => {
            error(StatusCode::METHOD_NOT_ALLOWED, &refused.to_string())
        }
        Err(PublishRefused::Unavailable(error)) => {
            tracing::error!(%error, "the npm packages failed a publication");
            unavailable()
        }
        Err(refused) => error(StatusCode::FORBIDDEN, &refused.to_string()),
    }
}

/// A package's dist-tags a client asked about: all of them, or one.
struct TagRequest<'a> {
    caller: &'a Caller,
    repository: &'a NpmRepository,
    package: &'a PackageName,
    tag: Option<&'a str>,
}

/// The package and tag a dist-tag request names: `-/package/<package>/dist-tags[/<tag>]`.
fn dist_tags_request(request: &str) -> Option<(PackageName, Option<&str>)> {
    let (package, rest) = request
        .strip_prefix("-/package/")?
        .split_once("/dist-tags")?;
    let tag = match rest {
        "" => None,
        rest => Some(rest.strip_prefix('/')?),
    };
    Some((package.parse().ok()?, tag))
}

/// The package's dist-tags; none when it has no version the caller may read, as its packument.
async fn listed_tags(
    packages: &impl NpmPackages,
    asked: &TagRequest<'_>,
    package: &str,
) -> Result<Option<BTreeMap<String, String>>, NpmPackagesUnavailable> {
    let tags = packages
        .tags(asked.caller, asked.repository, package)
        .await?;
    if !tags.is_empty() {
        return Ok(Some(tags));
    }
    let versions = packages
        .versions(asked.caller, asked.repository, package)
        .await?;
    Ok((!versions.is_empty()).then_some(tags))
}

/// `npm dist-tag ls`, `add` and `rm`.
async fn dist_tags(
    packages: &impl NpmPackages,
    asked: TagRequest<'_>,
    method: Method,
    body: Body,
) -> Response {
    let package = asked.package.to_string();
    let Some(tag) = asked.tag else {
        if method != Method::GET {
            return not_found();
        }
        return match listed_tags(packages, &asked, &package).await {
            Ok(Some(tags)) => Json(tags).into_response(),
            Ok(None) => not_found(),
            Err(failed) => {
                log_failed(&failed, "the npm packages failed a dist-tag listing");
                packages_failed(&failed)
            }
        };
    };
    if method == Method::DELETE && tag == LATEST {
        return error(StatusCode::BAD_REQUEST, "The latest tag cannot be removed");
    }
    let tag: TagName = match tag.parse() {
        Ok(tag) => tag,
        Err(invalid) => return error(StatusCode::BAD_REQUEST, &invalid.to_string()),
    };
    let changed = match method {
        Method::PUT => {
            let Some(version) = tagged_version(body).await else {
                return error(StatusCode::BAD_REQUEST, "The tag names no version");
            };
            packages
                .set_tag(asked.caller, asked.repository, &package, &tag, &version)
                .await
                .map(|()| StatusCode::CREATED)
        }
        Method::DELETE => packages
            .remove_tag(asked.caller, asked.repository, &package, &tag)
            .await
            .map(|()| StatusCode::OK),
        _ => return not_found(),
    };
    match changed {
        Ok(status) => (status, Json(json!({}))).into_response(),
        Err(TagRefused::NotPermitted) if is_anonymous(asked.caller) => unauthorized(),
        Err(TagRefused::VersionNotKept | TagRefused::TagNotKept) => not_found(),
        Err(refused @ TagRefused::NotLocal) => {
            error(StatusCode::METHOD_NOT_ALLOWED, &refused.to_string())
        }
        Err(TagRefused::Unavailable(error)) => {
            tracing::error!(%error, "the npm packages failed a dist-tag change");
            unavailable()
        }
        Err(refused) => error(StatusCode::FORBIDDEN, &refused.to_string()),
    }
}

/// The version a dist-tag request's body names, as the JSON string npm sends.
async fn tagged_version(body: Body) -> Option<String> {
    let body = to_bytes(body, MAX_TAG_BYTES).await.ok()?;
    serde_json::from_slice(&body).ok()
}

/// A tarball a client asked for.
struct Download<'a> {
    caller: &'a Caller,
    repository: &'a NpmRepository,
    package: &'a PackageName,
    version: &'a str,
}

/// The package and version a tarball request names: `<package>/-/<name>-<version>.tgz`, the
/// scope left out of the file name.
fn tarball_request(request: &str) -> Option<(PackageName, &str)> {
    let (package, file) = request.split_once("/-/")?;
    let package: PackageName = package.parse().ok()?;
    let version = tarball_version(&package, file)?;
    Some((package, version))
}

/// The tarball's bytes, or why they may not pass.
async fn download(
    packages: &impl NpmPackages,
    asked: Download<'_>,
    origin: &PublicOrigin,
) -> Response {
    let tarball = packages
        .tarball(
            asked.caller,
            asked.repository,
            &asked.package.to_string(),
            asked.version,
        )
        .await;
    answered(tarball, asked.caller, origin)
}

/// The type and length of a tarball, as a HEAD tells them: policy is not asked.
async fn head(packages: &impl NpmPackages, asked: Download<'_>, origin: &PublicOrigin) -> Response {
    let tarball = packages
        .tarball_head(
            asked.caller,
            asked.repository,
            &asked.package.to_string(),
            asked.version,
        )
        .await;
    answered(tarball, asked.caller, origin)
}

fn answered(
    tarball: Result<NpmTarball, NpmPackagesUnavailable>,
    caller: &Caller,
    origin: &PublicOrigin,
) -> Response {
    match tarball {
        Ok(NpmTarball::Served { size, content }) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
                (header::CONTENT_LENGTH, size.to_string()),
            ],
            Body::from_stream(ReaderStream::new(content)),
        )
            .into_response(),
        Ok(NpmTarball::Refused {
            rule,
            denial,
            explanation,
        }) => {
            let denial = match origin.public_url() {
                Some(public_url) => format!("{public_url}/denials/{denial}"),
                None => denial,
            };
            let refused =
                format!("the download is refused by policy: rule `{rule}`, denial {denial}");
            let message = match explanation {
                Some(explanation) => format!("{refused}. {explanation}"),
                None => refused,
            };
            error(StatusCode::FORBIDDEN, &message)
        }
        Ok(NpmTarball::BeingEvaluated { retry_after }) => undecided(
            "the version is being evaluated by policy; retry shortly",
            retry_after,
        ),
        Ok(NpmTarball::CompositionGivenUp) => undecided(
            "the version could not be evaluated: reading its composition failed; an operator has to act before it can be installed",
            None,
        ),
        Ok(NpmTarball::MatchingGivenUp) => undecided(
            "the version could not be evaluated: matching it against the advisories failed; an operator has to act before it can be installed",
            None,
        ),
        Ok(NpmTarball::PolicyUnavailable { retry_after }) => {
            undecided("policy cannot be asked right now; retry later", retry_after)
        }
        Ok(NpmTarball::NotKept) if is_anonymous(caller) => unauthorized(),
        Ok(NpmTarball::NotKept) => not_found(),
        Err(failed) => {
            log_failed(&failed, "the npm packages failed a download");
            packages_failed(&failed)
        }
    }
}

/// Deprecates the versions `document` sends with their messages, as `npm deprecate` asks.
async fn deprecate(
    packages: &impl NpmPackages,
    caller: &Caller,
    repository: &NpmRepository,
    package: &PackageName,
    document: &[u8],
) -> Response {
    let deprecation = match Deprecation::read(&package.to_string(), document) {
        Ok(deprecation) => deprecation,
        Err(invalid) => return error(StatusCode::BAD_REQUEST, &invalid.to_string()),
    };
    match packages.deprecate(caller, repository, &deprecation).await {
        Ok(()) => Json(json!({})).into_response(),
        Err(DeprecateRefused::NotPermitted) if is_anonymous(caller) => unauthorized(),
        Err(refused @ DeprecateRefused::NotLocal) => {
            error(StatusCode::METHOD_NOT_ALLOWED, &refused.to_string())
        }
        Err(DeprecateRefused::Unavailable(error)) => {
            tracing::error!(%error, "the npm packages failed a deprecation");
            unavailable()
        }
        Err(refused) => error(StatusCode::FORBIDDEN, &refused.to_string()),
    }
}

/// What a client asked of a package's packument.
struct Asked<'a> {
    caller: &'a Caller,
    repository: &'a NpmRepository,
    package: &'a PackageName,
    headers: &'a HeaderMap,
}

/// A packument every request that waited for it is answered, or why it has none to send.
type Assembled = Result<HeldJson, NotAssembled>;

#[derive(Clone)]
enum NotAssembled {
    /// The package has no version the caller may read.
    NoVersion,
    Packages(Arc<NpmPackagesUnavailable>),
    /// A version's metadata is no JSON.
    Metadata,
    NoMemoryLeft(ShareRefused),
}

/// The package's packument, in the form the client accepts.
async fn serve_packument(
    packages: &impl NpmPackages,
    turns: &PackumentTurns<Assembled>,
    memory: &MemoryBudget,
    asked: Asked<'_>,
    tarballs: String,
) -> Response {
    // The tags come first: a remote that never read the package waits on its upstream for them,
    // and no such wait may take a place.
    let tags = match packages
        .tags(asked.caller, asked.repository, &asked.package.to_string())
        .await
    {
        Ok(tags) => tags,
        Err(error) => {
            log_failed(&error, "the npm packages failed a packument");
            return packages_failed(&error);
        }
    };
    let is_abbreviated = accepts_abbreviated(asked.headers);
    let same = AskedPackument {
        package: asked.package.clone(),
        tarballs: tarballs.clone(),
        caller: asked.caller.clone(),
        is_abbreviated,
        tags: tags.clone(),
    };
    let assembling = assembled(packages, memory, &asked, &tags, &tarballs);
    let served = match turns.answer(same, assembling).await {
        Ok(served) => served,
        Err(NotAssembled::NoVersion) => return not_found(),
        Err(NotAssembled::Packages(error)) => return packages_failed(&error),
        Err(NotAssembled::Metadata) => return unavailable(),
        Err(NotAssembled::NoMemoryLeft(refused)) => return no_memory_left(&refused),
    };
    let content_type = match is_abbreviated {
        true => ABBREVIATED,
        false => JSON,
    };
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::VARY, "Accept, Accept-Encoding"),
    ];
    match served.answering(asked.headers, memory).await {
        Ok(answer) => (headers, answer).into_response(),
        Err(refused) => no_memory_left(&refused),
    }
}

/// The packument as it is sent, the versions it was assembled from let go.
async fn assembled(
    packages: &impl NpmPackages,
    memory: &MemoryBudget,
    asked: &Asked<'_>,
    tags: &BTreeMap<String, String>,
    tarballs: &str,
) -> Assembled {
    let compressed = compressed(packages, asked, tags, tarballs).await?;
    let held = compressed.held_within(memory).await;
    held.map_err(NotAssembled::NoMemoryLeft)
}

async fn compressed(
    packages: &impl NpmPackages,
    asked: &Asked<'_>,
    tags: &BTreeMap<String, String>,
    tarballs: &str,
) -> Result<CompressedJson, NotAssembled> {
    let versions = packages
        .versions(asked.caller, asked.repository, &asked.package.to_string())
        .await
        .map_err(|error| {
            log_failed(&error, "the npm packages failed a packument");
            NotAssembled::Packages(Arc::new(error))
        })?;
    let packument = match accepts_abbreviated(asked.headers) {
        true => abbreviated_packument(asked.package, &versions, tags, tarballs),
        false => packument(asked.package, &versions, tags, tarballs),
    }
    .ok_or(NotAssembled::NoVersion)?;
    CompressedJson::of(&packument).map_err(|error| {
        tracing::error!(%error, "a version's metadata is no JSON");
        NotAssembled::Metadata
    })
}

fn accepts_abbreviated(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains(ABBREVIATED))
}

fn is_anonymous(caller: &Caller) -> bool {
    caller.principal() == PrincipalId::ANONYMOUS
}

/// The caller a request's bearer token names, anonymous without one; none for a token that
/// names nobody.
async fn caller(
    identity: &impl Identity,
    headers: &HeaderMap,
) -> Result<Option<Caller>, IdentityError> {
    match bearer(headers) {
        Some(bearer) => identity.resolve(bearer).await,
        None => Ok(Some(Caller::anonymous())),
    }
}

/// The name of the caller's principal now, as `npm whoami` prints it; an anonymous caller, or one
/// nobody is named after any more, is asked to authenticate.
async fn whoami(names: &impl PrincipalNames, caller: &Caller) -> Response {
    if is_anonymous(caller) {
        return unauthorized();
    }
    let principal = caller.principal();
    match names.names(&[principal]).await {
        Ok(mut named) => match named.remove(&principal) {
            Some(name) => Json(json!({ "username": name })).into_response(),
            None => unauthorized(),
        },
        Err(error) => {
            tracing::error!(%error, "the principal names failed npm whoami");
            unavailable()
        }
    }
}

/// Whether `path` asks `endpoint` of the registry, under a repository or not.
fn is_asking(path: &str, endpoint: &str) -> bool {
    path == endpoint || path.ends_with(&format!("/{endpoint}"))
}

/// Whether `path` looks a user up, as `npm owner` does first, under a repository or not.
fn is_user_lookup(path: &str) -> bool {
    path.starts_with(USER) || path.contains(&format!("/{USER}"))
}

fn is_revision_write(method: &Method, request: &str) -> bool {
    (method == Method::DELETE || method == Method::PUT) && request.contains(REVISION)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

pub(super) fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "Not found")
}

fn unauthorized() -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "Unauthorized");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Bearer"),
    );
    response
}

/// Unavailable until policy decides, asked again after `retry_after`.
fn undecided(message: &str, retry_after: Option<Duration>) -> Response {
    let mut response = error(StatusCode::SERVICE_UNAVAILABLE, message);
    response.extensions_mut().insert(RefusedOnPurpose);
    if let Some(retry_after) = retry_after {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            header::HeaderValue::from(retry_after.as_secs()),
        );
    }
    response
}

pub(super) fn unavailable() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable")
}

/// A bad gateway where a remote's upstream failed the read, unavailable with its wait where it
/// limits requests, and unavailable where Vauban failed.
/// Logs `failed`: a warning where the upstream limits requests, an error otherwise.
fn log_failed(failed: &NpmPackagesUnavailable, what: &str) {
    match failed {
        NpmPackagesUnavailable::UpstreamLimited { .. }
        | NpmPackagesUnavailable::UpstreamTooLarge(_)
        | NpmPackagesUnavailable::PastQuota => tracing::warn!(%failed, "{what}"),
        _ => tracing::error!(%failed, "{what}"),
    }
}

fn packages_failed(failed: &NpmPackagesUnavailable) -> Response {
    match failed {
        NpmPackagesUnavailable::UpstreamFailed(_) => error(StatusCode::BAD_GATEWAY, "Bad gateway"),
        NpmPackagesUnavailable::UpstreamTooLarge(_) => {
            error(StatusCode::UNPROCESSABLE_ENTITY, &failed.to_string())
        }
        NpmPackagesUnavailable::UpstreamLimited { retry_after } => {
            undecided("the upstream limits requests; retry later", *retry_after)
        }
        NpmPackagesUnavailable::PastQuota => error(StatusCode::FORBIDDEN, &failed.to_string()),
        NpmPackagesUnavailable::Unavailable(_) => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tarball_policy_cannot_decide_is_refused_on_purpose_even_where_no_retry_passes() {
        let refused = undecided("the version could not be evaluated", None);

        assert!(refused.extensions().get::<RefusedOnPurpose>().is_some());
    }

    #[test]
    fn a_package_too_large_to_pull_through_is_refused_as_one_no_retry_passes() {
        let refused = packages_failed(&NpmPackagesUnavailable::UpstreamTooLarge("80 MiB".into()));

        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn an_upstream_limiting_requests_is_a_meant_answer_even_with_no_wait() {
        let limited =
            packages_failed(&NpmPackagesUnavailable::UpstreamLimited { retry_after: None });
        assert!(limited.extensions().get::<RefusedOnPurpose>().is_some());
    }
}
