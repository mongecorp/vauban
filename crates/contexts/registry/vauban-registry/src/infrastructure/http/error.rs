//! The distribution specification's error codes, in its JSON envelope.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub(super) enum OciError {
    NameInvalid,
    NameUnknown,
    /// Who is asking must sign in: carries the challenge that says where.
    Unauthorized(String),
    Denied,
    DigestInvalid,
    BlobUnknown,
    BlobUploadUnknown,
    BlobUploadInvalid,
    ManifestInvalid,
    ManifestBlobUnknown,
    ManifestUnknown,
    TagImmutable,
    QuotaExceeded,
    Unsupported,
    TooManyRequests(Option<String>),
    Unavailable,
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
            Self::Unavailable => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "the registry could not complete the request",
            ),
        }
    }
}

impl IntoResponse for OciError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.code();
        let body = serde_json::json!({ "errors": [{ "code": code, "message": message }] });
        let mut response = (status, Json(body)).into_response();
        if let Self::Unauthorized(challenge) = &self
            && let Ok(value) = axum::http::HeaderValue::from_str(challenge)
        {
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
        if let Self::TooManyRequests(Some(retry_after)) = &self
            && let Ok(value) = axum::http::HeaderValue::from_str(retry_after)
        {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, value);
        }
        response
    }
}
