//! The distribution specification's error codes, in its JSON envelope.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use time::format_description::well_known::Rfc3339;
use vauban_memory_budget::BodyRefused;
use vauban_policy_contract::{EvaluationStep, Refusal, Undecided};
use vauban_telemetry::RefusedOnPurpose;

#[derive(Debug, Clone)]
pub(super) enum OciError {
    NameInvalid,
    NameUnknown,
    /// Who is asking must sign in: carries the challenge that says where.
    Unauthorized(String),
    Denied,
    /// A repository that enforces policy refused the pull: the protocol's `DENIED`, naming why
    /// and, where people reach Vauban is known, the address of its denial.
    RefusedByPolicy {
        refusal: Box<Refusal>,
        address: Option<String>,
    },
    DigestInvalid,
    BlobUnknown,
    BlobUploadUnknown,
    BlobUploadInvalid,
    ManifestInvalid,
    /// An image manifest that cannot be read as both specifications require: the protocol's
    /// `MANIFEST_INVALID`, saying why.
    ManifestUnreadable(String),
    ManifestBlobUnknown,
    ManifestUnknown,
    TagImmutable,
    Retired,
    QuotaExceeded,
    Unsupported,
    TooManyRequests(Option<String>),
    AccessUndecidable,
    /// A remote's upstream could not answer: a fault of the registry it relies on, not its own.
    UpstreamUnreachable,
    /// The same, for an image an index kept here lists and nobody asked for before.
    ListedNotHeldYet,
    Unavailable,
    /// A repository that enforces policy has no verdict on the artefact yet: a retry passes once
    /// it is judged.
    BeingEvaluated,
    /// A repository that enforces policy holds an artefact whose composition is not recorded yet.
    CompositionNotRecorded,
    /// Evaluating the artefact failed for good at that step.
    CouldNotBeEvaluated(EvaluationStep),
    /// A repository that enforces policy could not ask it.
    PolicyUnavailable,
}

impl From<BodyRefused> for OciError {
    fn from(refused: BodyRefused) -> Self {
        match refused {
            BodyRefused::Unreadable(_) => Self::ManifestInvalid,
            BodyRefused::OverBudget(refused) => {
                tracing::warn!(%refused, "a manifest pushed found no memory left");
                Self::Unavailable
            }
        }
    }
}

impl OciError {
    fn code(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::NameInvalid => (
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "invalid repository name",
            ),
            Self::Unauthorized(_) => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "authentication required",
            ),
            Self::Denied => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "requested access to the resource is denied",
            ),
            Self::RefusedByPolicy { .. } => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "the pull is refused by policy",
            ),
            Self::NameUnknown => (
                StatusCode::NOT_FOUND,
                "NAME_UNKNOWN",
                "repository name not known to registry",
            ),
            Self::DigestInvalid => (
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "provided digest did not match uploaded content",
            ),
            Self::BlobUnknown => (
                StatusCode::NOT_FOUND,
                "BLOB_UNKNOWN",
                "blob unknown to registry",
            ),
            Self::BlobUploadUnknown => (
                StatusCode::NOT_FOUND,
                "BLOB_UPLOAD_UNKNOWN",
                "blob upload unknown to registry",
            ),
            Self::BlobUploadInvalid => (
                StatusCode::BAD_REQUEST,
                "BLOB_UPLOAD_INVALID",
                "blob upload invalid",
            ),
            Self::ManifestInvalid => (
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "manifest invalid",
            ),
            Self::ManifestUnreadable(_) => (
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "manifest invalid",
            ),
            Self::ManifestBlobUnknown => (
                StatusCode::BAD_REQUEST,
                "MANIFEST_BLOB_UNKNOWN",
                "manifest references a blob unknown to registry",
            ),
            Self::ManifestUnknown => (
                StatusCode::NOT_FOUND,
                "MANIFEST_UNKNOWN",
                "manifest unknown to registry",
            ),
            Self::TagImmutable => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "the tag is immutable in this repository and points at another manifest",
            ),
            Self::Retired => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "the repository is no longer declared and is kept read-only",
            ),
            Self::QuotaExceeded => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "the repository's storage quota does not leave room for this write",
            ),
            Self::Unsupported => (
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "the operation is unsupported",
            ),
            Self::TooManyRequests(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "TOOMANYREQUESTS",
                "the upstream is rate limiting; retry later",
            ),
            Self::AccessUndecidable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "who may do this cannot be decided right now; retry later",
            ),
            Self::UpstreamUnreachable => (
                StatusCode::BAD_GATEWAY,
                "UNKNOWN",
                "the upstream registry could not be reached",
            ),
            Self::ListedNotHeldYet => (
                StatusCode::BAD_GATEWAY,
                "UNKNOWN",
                "this platform of the image is not held here yet, and the upstream registry could not be reached",
            ),
            Self::Unavailable => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "the registry could not complete the request",
            ),
            Self::BeingEvaluated => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "the image is being evaluated by policy; retry shortly",
            ),
            Self::CompositionNotRecorded => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "Being evaluated: its composition is not recorded yet. Retry shortly.",
            ),
            Self::CouldNotBeEvaluated(EvaluationStep::Composition) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "Could not be evaluated: reading its composition failed. An operator has to act before it can be pulled.",
            ),
            Self::CouldNotBeEvaluated(EvaluationStep::Matching) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "Could not be evaluated: matching it against the advisories failed. An operator has to act before it can be pulled.",
            ),
            Self::PolicyUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "UNKNOWN",
                "policy cannot be asked right now; retry later",
            ),
        }
    }
}

impl IntoResponse for OciError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.code();
        let body = match &self {
            Self::RefusedByPolicy { refusal, address } => serde_json::json!({ "errors": [{
                "code": code,
                "message": refused_message(message, refusal, address.as_deref()),
                "detail": detail(refusal, address.as_deref()),
            }] }),
            Self::ManifestUnreadable(why) => {
                serde_json::json!({ "errors": [{ "code": code, "message": why }] })
            }
            _ => serde_json::json!({ "errors": [{ "code": code, "message": message }] }),
        };
        let mut response = (status, Json(body)).into_response();
        if let Self::Unauthorized(challenge) = &self
            && let Ok(value) = axum::http::HeaderValue::from_str(challenge)
        {
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
        let retry_after = match &self {
            Self::TooManyRequests(retry_after) => retry_after.clone(),
            Self::BeingEvaluated | Self::CompositionNotRecorded => {
                seconds(Undecided::BeingEvaluated)
            }
            Self::PolicyUnavailable => seconds(Undecided::PolicyUnavailable),
            _ => None,
        };
        if let Self::CouldNotBeEvaluated(_) = &self {
            response.extensions_mut().insert(RefusedOnPurpose);
        }
        if let Some(retry_after) = retry_after
            && let Ok(value) = axum::http::HeaderValue::from_str(&retry_after)
        {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, value);
        }
        response
    }
}

/// How long a client waits before pulling again, in seconds.
fn seconds(undecided: Undecided) -> Option<String> {
    undecided
        .retry_after()
        .map(|retry_after| retry_after.as_secs().to_string())
}

/// What a refused pull tells the client: the rule and the denial, then what policy words more.
fn refused_message(message: &str, refusal: &Refusal, address: Option<&str>) -> String {
    let denial = address.unwrap_or(refusal.reference.as_str());
    let refused = format!("{message}: rule `{}`, denial {denial}", refusal.rule);
    match &refusal.explanation {
        Some(explanation) => format!("{refused}. {explanation}"),
        None => refused,
    }
}

/// Why policy refused, for a client to act on.
fn detail(refusal: &Refusal, address: Option<&str>) -> serde_json::Value {
    let mut detail = serde_json::json!({
        "rule": refusal.rule,
        "denial": refusal.reference.as_str(),
        "rule_modified_at": refusal.rule_modified_at.format(&Rfc3339).ok(),
        "advisory": refusal.advisory,
        "component": refusal.component,
        "path": refusal.path,
    });
    if let Some(address) = address {
        detail["address"] = address.into();
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pull_policy_cannot_decide_is_refused_on_purpose_even_where_no_retry_passes() {
        let refused = OciError::CouldNotBeEvaluated(EvaluationStep::Composition).into_response();

        assert!(refused.extensions().get::<RefusedOnPurpose>().is_some());
    }
}
