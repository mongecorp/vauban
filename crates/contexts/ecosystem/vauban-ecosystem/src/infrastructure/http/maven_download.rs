//! What Maven resolves from a repository: each file, as far as policy lets its release pass, the
//! checksums beside it, and each artifact's and each snapshot's `maven-metadata.xml`.

use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio_util::io::ReaderStream;
use vauban_identity_contract::Caller;
use vauban_public_origin::PublicOrigin;
use vauban_telemetry::RefusedOnPurpose;

use super::maven::{malformed, not_found, plain};
use crate::application::port::{
    MavenDownloads, MavenDownloadsUnavailable, MavenFileDownload, MavenRepository,
};
use crate::domain::{
    ChecksumAlgorithm, MavenPath, MavenWrite, artifact_metadata, version_metadata,
};

/// A GET, or a HEAD that answers the same without the bytes and without asking policy.
pub(super) async fn download(
    downloads: &impl MavenDownloads,
    caller: &Caller,
    repository: &MavenRepository,
    request: &str,
    is_head: bool,
    origin: &PublicOrigin,
) -> Response {
    let Ok(read) = MavenWrite::read(request) else {
        return malformed();
    };
    match read {
        MavenWrite::File(file) if is_head => {
            let size = downloads.size(caller, repository, &file).await;
            match size {
                Ok(Some(size)) => served(content_type(&file), size, Body::empty()),
                Ok(None) => not_found(),
                Err(failed) => unavailable(&failed),
            }
        }
        MavenWrite::File(file) => {
            let downloaded = downloads.file(caller, repository, &file).await;
            match downloaded {
                Ok(downloaded) => answered(&file, downloaded, origin),
                Err(failed) => unavailable(&failed),
            }
        }
        MavenWrite::Checksum { file, algorithm } => {
            let checksum = downloads
                .checksum(caller, repository, &file, algorithm)
                .await;
            match checksum {
                Ok(Some(checksum)) => {
                    let size = checksum.len() as u64;
                    let body = if is_head {
                        Body::empty()
                    } else {
                        Body::from(checksum)
                    };
                    served("text/plain", size, body)
                }
                Ok(None) => not_found(),
                Err(failed) => unavailable(&failed),
            }
        }
        MavenWrite::ArtifactMetadata {
            group,
            artifact,
            checksum,
        } => {
            let held = downloads
                .artifact_versions(caller, repository, &group, &artifact)
                .await;
            match held {
                Ok(Some(held)) => metadata(
                    artifact_metadata(
                        &group,
                        &artifact,
                        &held.versions,
                        &held.plugins,
                        held.last_updated,
                    ),
                    checksum,
                    is_head,
                ),
                Ok(None) => not_found(),
                Err(failed) => unavailable(&failed),
            }
        }
        MavenWrite::VersionMetadata {
            group,
            artifact,
            version,
            checksum,
        } => {
            let stated = downloads
                .snapshot_versions(caller, repository, &group, &artifact, &version)
                .await;
            match stated {
                Ok(Some(stated)) => metadata(
                    version_metadata(&group, &artifact, &version, &stated),
                    checksum,
                    is_head,
                ),
                Ok(None) => not_found(),
                Err(failed) => unavailable(&failed),
            }
        }
    }
}

/// A `maven-metadata.xml` document, or its checksum by `checksum`.
fn metadata(document: String, checksum: Option<ChecksumAlgorithm>, is_head: bool) -> Response {
    let (content_type, text) = match checksum {
        Some(algorithm) => ("text/plain", algorithm.digest(document.as_bytes())),
        None => ("application/xml", document),
    };
    let size = text.len() as u64;
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(text)
    };
    served(content_type, size, body)
}

fn answered(file: &MavenPath, downloaded: MavenFileDownload, origin: &PublicOrigin) -> Response {
    match downloaded {
        MavenFileDownload::Served { size, content } => served(
            content_type(file),
            size,
            Body::from_stream(ReaderStream::new(content)),
        ),
        MavenFileDownload::Refused {
            rule,
            denial,
            explanation,
        } => {
            let denial = match origin.public_url() {
                Some(public_url) => format!("{public_url}/denials/{denial}"),
                None => denial,
            };
            let refused =
                format!("The download is refused by policy: rule `{rule}`, denial {denial}");
            let message = match explanation {
                Some(explanation) => format!("{refused}. {explanation}"),
                None => refused,
            };
            plain(StatusCode::FORBIDDEN, &message)
        }
        MavenFileDownload::WithoutMainArchive => plain(
            StatusCode::FORBIDDEN,
            "This release holds no main archive for policy to judge; an enforced repository refuses it",
        ),
        MavenFileDownload::WithSeveralMainArchives => plain(
            StatusCode::FORBIDDEN,
            "This release holds more than one main archive and its pom packages none of them; an enforced repository refuses it",
        ),
        MavenFileDownload::BeingEvaluated { retry_after } => undecided(
            "The release is being evaluated by policy; retry shortly",
            retry_after,
        ),
        MavenFileDownload::CompositionGivenUp => undecided(
            "The release could not be evaluated: reading its composition failed; an operator has to act before it can be resolved",
            None,
        ),
        MavenFileDownload::MatchingGivenUp => undecided(
            "The release could not be evaluated: matching it against the advisories failed; an operator has to act before it can be resolved",
            None,
        ),
        MavenFileDownload::PolicyUnavailable { retry_after } => {
            undecided("Policy cannot be asked right now; retry later", retry_after)
        }
        MavenFileDownload::NotKept => not_found(),
    }
}

fn served(content_type: &'static str, size: u64, body: Body) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CONTENT_LENGTH, HeaderValue::from(size)),
        ],
        body,
    )
        .into_response()
}

/// The media type of a file, by its extension.
fn content_type(file: &MavenPath) -> &'static str {
    match file.extension.as_str() {
        "jar" => "application/java-archive",
        "pom" => "application/xml",
        _ => "application/octet-stream",
    }
}

/// Unavailable until policy decides, asked again after `retry_after`.
fn undecided(message: &str, retry_after: Option<Duration>) -> Response {
    let mut response = plain(StatusCode::SERVICE_UNAVAILABLE, message);
    response.extensions_mut().insert(RefusedOnPurpose);
    if let Some(retry_after) = retry_after {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from(retry_after.as_secs()),
        );
    }
    response
}

fn unavailable(failed: &MavenDownloadsUnavailable) -> Response {
    match failed {
        MavenDownloadsUnavailable::UpstreamFailed(_) => {
            tracing::error!(%failed, "the Maven files failed a download");
            plain(StatusCode::BAD_GATEWAY, "Bad gateway")
        }
        MavenDownloadsUnavailable::UpstreamLimited { retry_after } => {
            tracing::warn!(%failed, "the Maven files failed a download");
            undecided("The upstream limits requests; retry later", *retry_after)
        }
        MavenDownloadsUnavailable::PastQuota => {
            tracing::warn!(%failed, "the Maven files failed a download");
            plain(StatusCode::FORBIDDEN, &failed.to_string())
        }
        MavenDownloadsUnavailable::Unavailable(_) => {
            tracing::error!(%failed, "the Maven files failed a download");
            plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_policy_cannot_decide_is_refused_on_purpose_even_where_no_retry_passes() {
        let refused = undecided("The release could not be evaluated", None);

        assert!(refused.extensions().get::<RefusedOnPurpose>().is_some());
    }

    #[test]
    fn an_upstream_limiting_requests_is_a_meant_answer_even_with_no_wait() {
        let limited =
            unavailable(&MavenDownloadsUnavailable::UpstreamLimited { retry_after: None });
        assert!(limited.extensions().get::<RefusedOnPurpose>().is_some());
    }
}
