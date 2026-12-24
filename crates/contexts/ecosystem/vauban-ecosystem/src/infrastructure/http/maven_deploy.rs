//! `mvn deploy`'s writes to a Maven repository: each file, the checksums beside it, and the
//! artifact's metadata, which Vauban generates itself and so takes without keeping.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use tokio_util::io::StreamReader;
use vauban_identity_contract::{Caller, PrincipalId};

use super::maven::{malformed, not_found, plain, unauthorized};
use crate::application::port::{
    MavenDeployRefused, MavenDeployed, MavenDeployments, MavenRepository,
};
use crate::domain::MavenWrite;

/// The largest checksum body read: a digest, and the file name some tools write after it.
const LARGEST_CHECKSUM_BYTES: usize = 1024;

/// The largest artifact metadata read before it is set aside.
const LARGEST_METADATA_BYTES: usize = 1024 * 1024;

pub(super) async fn deploy(
    deployments: &impl MavenDeployments,
    caller: &Caller,
    repository: &MavenRepository,
    request: &str,
    body: Body,
) -> Response {
    let Ok(write) = MavenWrite::read(request) else {
        return malformed();
    };
    let deployed = match write {
        MavenWrite::File(file) if file.is_a_snapshot_without_its_build() => {
            return plain(
                StatusCode::BAD_REQUEST,
                "A snapshot is deployed under its build's timestamp and number; this file names none",
            );
        }
        MavenWrite::File(file) => {
            let body = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
            deployments.deploy(caller, repository, &file, body).await
        }
        MavenWrite::Checksum { file, algorithm } => {
            let Ok(sent) = to_bytes(body, LARGEST_CHECKSUM_BYTES).await else {
                return plain(StatusCode::PAYLOAD_TOO_LARGE, "The checksum is too large");
            };
            let stated = algorithm.stated(&String::from_utf8_lossy(&sent));
            deployments
                .verify(caller, repository, &file, algorithm, stated)
                .await
                .map(|()| MavenDeployed::Created)
        }
        MavenWrite::ArtifactMetadata { .. } | MavenWrite::VersionMetadata { .. } => {
            if to_bytes(body, LARGEST_METADATA_BYTES).await.is_err() {
                return plain(StatusCode::PAYLOAD_TOO_LARGE, "The metadata is too large");
            }
            deployments
                .may_deploy(caller, repository)
                .await
                .map(|()| MavenDeployed::Created)
        }
    };
    match deployed {
        Ok(MavenDeployed::Created) => plain(StatusCode::CREATED, "Created"),
        Ok(MavenDeployed::AlreadyHeld) => plain(StatusCode::OK, "Already held with the same bytes"),
        Err(refused) => refusal(caller, refused),
    }
}

fn refusal(caller: &Caller, refused: MavenDeployRefused) -> Response {
    match refused {
        MavenDeployRefused::NotPermitted if caller.principal() == PrincipalId::ANONYMOUS => {
            unauthorized()
        }
        MavenDeployRefused::Virtual(_) | MavenDeployRefused::Remote(_) => {
            let mut response = plain(StatusCode::METHOD_NOT_ALLOWED, &refused.to_string());
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            response
        }
        MavenDeployRefused::Taken => plain(StatusCode::CONFLICT, &refused.to_string()),
        MavenDeployRefused::TooLarge => plain(StatusCode::PAYLOAD_TOO_LARGE, &refused.to_string()),
        MavenDeployRefused::NotDeployed => not_found(),
        MavenDeployRefused::Mismatch => plain(StatusCode::BAD_REQUEST, &refused.to_string()),
        MavenDeployRefused::Unavailable(error) => {
            tracing::error!(%error, "the Maven deployments failed a request");
            plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable").into_response()
        }
        MavenDeployRefused::NotPermitted
        | MavenDeployRefused::Retired
        | MavenDeployRefused::QuotaExceeded => plain(StatusCode::FORBIDDEN, &refused.to_string()),
    }
}
