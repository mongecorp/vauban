//! `/api/repository-trust/{name}`: whom a repository trusts to sign, read by whoever may read the
//! repository and declared, over the version read, by whoever may set its policy.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{Audit, Authorisation, Caller, PrincipalId, Sessions};

use crate::application::port::{RepositoryAuthorities, TrustPolicies};
use crate::application::{RepositoryTrust, RepositoryTrustError, declare_trust, repository_trust};
use crate::domain::{Signer, TrustDeclaration, described};

pub const REPOSITORY_TRUST: &str = "/api/repository-trust/{*name}";
/// Whom one repository trusts, as the home offers it: its name expanded with its slashes kept.
pub const REPOSITORY_TRUST_OF: &str = "/api/repository-trust/{+name}";
const REPOSITORY_TRUST_ROOT: &str = "/api/repository-trust";
/// Far more than any trust policy a person declares.
const DECLARATION_LIMIT: usize = 256 * 1024;

/// What the repository trust route answers from.
pub struct RepositoryTrustApi<P, R, Z, A, S> {
    policies: P,
    repositories: R,
    authorisation: Z,
    audit: A,
    sessions: S,
}

impl<P, R, Z, A, S> RepositoryTrustApi<P, R, Z, A, S> {
    pub fn new(policies: P, repositories: R, authorisation: Z, audit: A, sessions: S) -> Self {
        Self {
            policies,
            repositories,
            authorisation,
            audit,
            sessions,
        }
    }
}

type Shared<P, R, Z, A, S> = State<Arc<RepositoryTrustApi<P, R, Z, A, S>>>;

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: String,
    pub status: u16,
}

/// A signer trusted: the identity its keyless certificate names, and the issuer that vouched.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrustedSignerView {
    #[schema(
        example = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
    )]
    identity: String,
    #[schema(example = "https://token.actions.githubusercontent.com")]
    issuer: String,
}

/// A public key trusted: the public key alone, its algorithm and its fingerprint; or, for a key
/// kept before it was checked that no signature can be verified with, that it is unreadable.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustedKeyView {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n")]
    key: Option<String>,
    /// `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` or `rsa`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "ecdsa-p256")]
    algorithm: Option<&'static str>,
    /// `sha256:` and the hex digest of the key's DER SubjectPublicKeyInfo.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577")]
    fingerprint: Option<String>,
    is_readable: bool,
}

impl TrustedKeyView {
    fn of(kept: &str) -> Self {
        match described(kept) {
            Some(described) => Self {
                key: Some(described.key),
                algorithm: Some(described.algorithm),
                fingerprint: Some(described.fingerprint),
                is_readable: true,
            },
            None => Self {
                key: None,
                algorithm: None,
                fingerprint: None,
                is_readable: false,
            },
        }
    }
}

impl From<Signer> for TrustedSignerView {
    fn from(signer: Signer) -> Self {
        Self {
            identity: signer.identity,
            issuer: signer.issuer,
        }
    }
}

/// Whom a repository is to trust: signers matched exactly by identity and issuer, and PEM public
/// keys. Either may be left out, and nothing else may be named.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclareTrust {
    #[serde(default)]
    signers: Vec<DeclaredSigner>,
    #[serde(default)]
    keys: Vec<String>,
}

/// A signer to trust: nothing but an identity and the issuer that vouches for it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclaredSigner {
    #[schema(
        example = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
    )]
    identity: String,
    #[schema(example = "https://token.actions.githubusercontent.com")]
    issuer: String,
}

impl From<DeclareTrust> for TrustDeclaration {
    fn from(declared: DeclareTrust) -> Self {
        Self {
            signers: declared
                .signers
                .into_iter()
                .map(|signer| Signer {
                    identity: signer.identity,
                    issuer: signer.issuer,
                })
                .collect(),
            keys: declared.keys,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryTrustLinks {
    #[serde(rename = "self")]
    own: Affordance,
    /// Declaring another trust policy over the version read: offered to who may set the
    /// repository's policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    declare: Option<Affordance>,
}

/// Whom a repository trusts to sign. Its version is also the answer's `ETag`, which a declaration
/// names in `If-Match`; a repository that declared none is at version 0 and trusts nobody.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryTrustView {
    #[schema(example = "acme/app")]
    repository: String,
    version: i64,
    signers: Vec<TrustedSignerView>,
    /// The public keys trusted, each as declared, with its algorithm and fingerprint.
    keys: Vec<TrustedKeyView>,
    /// Whether a signature made with a declared key is verified: not yet, so a repository trusting
    /// keys alone has every artefact it holds refused where a signature is required.
    #[serde(rename = "areKeysVerified")]
    are_keys_verified: bool,
    links: RepositoryTrustLinks,
}

impl RepositoryTrustView {
    fn of(name: String, trust: RepositoryTrust) -> Self {
        let href = format!("{REPOSITORY_TRUST_ROOT}/{name}");
        let declare = trust.can_declare.then(|| Affordance {
            method: "PUT",
            href: href.clone(),
        });
        Self {
            repository: name,
            version: trust.policy.version,
            signers: trust.policy.signers.into_iter().map(Into::into).collect(),
            keys: trust
                .policy
                .keys
                .iter()
                .map(|kept| TrustedKeyView::of(kept))
                .collect(),
            are_keys_verified: false,
            links: RepositoryTrustLinks {
                own: Affordance {
                    method: "GET",
                    href,
                },
                declare,
            },
        }
    }
}

fn problem(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
        detail: detail.into(),
        status: status.as_u16(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

fn tagged(version: i64) -> HeaderValue {
    format!("\"{version}\"")
        .parse()
        .expect("a quoted number is a header value")
}

/// The version an `If-Match` names; none when it names no version.
fn version_named(headers: &HeaderMap) -> Option<Option<i64>> {
    let named = headers.get(header::IF_MATCH)?;
    Some(
        named
            .to_str()
            .ok()
            .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"')?.parse().ok()),
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:trust-policy-unavailable",
        "The trust policy cannot be read or declared for now.",
    )
}

/// Why a request names no one signed in.
enum Unidentified {
    SignedOut,
    Unavailable,
}

impl IntoResponse for Unidentified {
    fn into_response(self) -> Response {
        match self {
            Self::SignedOut => problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to continue.",
            ),
            Self::Unavailable => unavailable(),
        }
    }
}

/// The caller the session names.
async fn signed_in(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Caller, Unidentified> {
    let Some(cookies) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return Err(Unidentified::SignedOut);
    };
    match sessions.caller(cookies).await {
        Ok(Some(caller)) if caller.principal() != PrincipalId::ANONYMOUS => Ok(caller),
        Ok(_) => Err(Unidentified::SignedOut),
        Err(error) => {
            tracing::error!(%error, "the caller of a trust policy could not be told");
            Err(Unidentified::Unavailable)
        }
    }
}

fn refusal(error: RepositoryTrustError) -> Response {
    match error {
        RepositoryTrustError::Unknown => problem(
            StatusCode::NOT_FOUND,
            "urn:vauban:problem:repository-unknown",
            "No repository you may read goes by this name.",
        ),
        RepositoryTrustError::Refused => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:trust-policy-declaration-forbidden",
            "Only whoever may set this repository's policy may declare whom it trusts.",
        ),
        RepositoryTrustError::Stale => problem(
            StatusCode::PRECONDITION_FAILED,
            "urn:vauban:problem:trust-policy-changed-meanwhile",
            "The trust policy changed since it was read; read it again.",
        ),
        RepositoryTrustError::Untrustworthy(untrustworthy) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "urn:vauban:problem:trust-policy-unreadable",
            format!("The declaration is not a trust policy Vauban can keep: {untrustworthy}."),
        ),
        error => {
            tracing::error!(%error, "a trust policy could not be read or declared");
            unavailable()
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/repository-trust/{name}",
    operation_id = "read_repository_trust",
    tag = "repository trust",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 200, description = "Whom the repository trusts to sign; its version is the ETag", body = RepositoryTrustView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read goes by this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The trust policy cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, R, Z, A, S>(
    State(api): Shared<P, R, Z, A, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: TrustPolicies,
    R: RepositoryAuthorities,
    Z: Authorisation,
    A: Audit,
    S: Sessions,
{
    let caller = match signed_in(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let trust = repository_trust(
        &api.policies,
        &api.repositories,
        &api.authorisation,
        &caller,
        &name,
    )
    .await;
    match trust {
        Ok(trust) => {
            let etag = tagged(trust.policy.version);
            let view = RepositoryTrustView::of(name, trust);
            ([(header::ETAG, etag)], Json(view)).into_response()
        }
        Err(error) => refusal(error),
    }
}

#[utoipa::path(
    put,
    path = "/api/repository-trust/{name}",
    operation_id = "declare_repository_trust",
    tag = "repository trust",
    params(
        ("name" = String, Path, description = "The repository's name, slashes and all"),
        ("If-Match" = String, Header, description = "The ETag of the trust policy the declaration was read over")
    ),
    request_body = DeclareTrust,
    responses(
        (status = 204, description = "The declaration is in force; the ETag is its version"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller may not set the repository's policy", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read goes by this name", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "The trust policy changed since it was read", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "The declaration is larger than any trust policy"),
        (status = 422, description = "The declaration names something a trust policy does not, or is not a trust policy Vauban can keep", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "The request names no version the declaration was read over", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The trust policy cannot be declared for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn declare<P, R, Z, A, S>(
    State(api): Shared<P, R, Z, A, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
    declaration: Result<Json<DeclareTrust>, JsonRejection>,
) -> Response
where
    P: TrustPolicies,
    R: RepositoryAuthorities,
    Z: Authorisation,
    A: Audit,
    S: Sessions,
{
    let caller = match signed_in(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let Some(named) = version_named(&headers) else {
        return problem(
            StatusCode::PRECONDITION_REQUIRED,
            "urn:vauban:problem:trust-policy-version-required",
            "Name the version this declaration was read over in If-Match.",
        );
    };
    let Some(read) = named else {
        return refusal(RepositoryTrustError::Stale);
    };
    let Json(declaration) = match declaration {
        Ok(declaration) => declaration,
        Err(unreadable) => {
            return problem(
                unreadable.status(),
                "urn:vauban:problem:trust-policy-unreadable",
                "The declaration is not a trust policy Vauban can read: it names `signers`, each an \
                 `identity` and an `issuer`, and `keys`, a list of PEM public keys, and nothing else.",
            );
        }
    };
    let declared = declare_trust(
        &api.policies,
        &api.repositories,
        &api.authorisation,
        &api.audit,
        &caller,
        &name,
        declaration.into(),
        read,
    )
    .await;
    match declared {
        Ok(version) => (StatusCode::NO_CONTENT, [(header::ETAG, tagged(version))]).into_response(),
        Err(error) => refusal(error),
    }
}

pub fn repository_trust_router<P, R, Z, A, S>(api: RepositoryTrustApi<P, R, Z, A, S>) -> Router
where
    P: TrustPolicies + 'static,
    R: RepositoryAuthorities + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(
            REPOSITORY_TRUST,
            get(read::<P, R, Z, A, S>).put(declare::<P, R, Z, A, S>),
        )
        .layer(DefaultBodyLimit::max(DECLARATION_LIMIT))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read, declare),
    tags((name = "repository trust", description = "Whom a repository trusts to sign, read and declared over the version read."))
)]
pub(super) struct RepositoryTrustDocument;
