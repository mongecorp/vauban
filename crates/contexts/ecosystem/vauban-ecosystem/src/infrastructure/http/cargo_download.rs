//! The `.crate` a repository serves, as far as policy lets it pass. Cargo prints the body of a
//! refusal as it is.

use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio_util::io::ReaderStream;
use vauban_public_origin::PublicOrigin;
use vauban_telemetry::RefusedOnPurpose;

use super::maven::plain;
use crate::application::port::CrateFile;

/// The longest wait Cargo keeps to between two of the four times it asks.
const LONGEST_WAIT: Duration = Duration::from_secs(10);

/// The `.crate`, or why it may not pass.
pub(super) fn answered(file: CrateFile, origin: &PublicOrigin) -> Response {
    match file {
        CrateFile::Served { size, content } => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
                (header::CONTENT_LENGTH, size.to_string()),
            ],
            Body::from_stream(ReaderStream::new(content)),
        )
            .into_response(),
        CrateFile::Refused {
            rule,
            denial,
            explanation,
        } => refused(&rule, &denial, explanation.as_deref(), origin),
        CrateFile::BeingEvaluated => undecided(
            "The crate is being evaluated by policy; retry shortly",
            Some(LONGEST_WAIT),
        ),
        CrateFile::CompositionGivenUp => undecided(
            "The crate could not be evaluated: reading its composition failed; an operator has to act before it can be downloaded",
            None,
        ),
        CrateFile::MatchingGivenUp => undecided(
            "The crate could not be evaluated: matching it against the advisories failed; an operator has to act before it can be downloaded",
            None,
        ),
        CrateFile::PolicyUnavailable => undecided(
            "Policy cannot be asked right now; retry later",
            Some(LONGEST_WAIT),
        ),
        CrateFile::NotKept => StatusCode::NOT_FOUND.into_response(),
    }
}

fn refused(rule: &str, denial: &str, explanation: Option<&str>, origin: &PublicOrigin) -> Response {
    let denial = match origin.public_url() {
        Some(public_url) => format!("{public_url}/supply/denials/{denial}"),
        None => denial.to_owned(),
    };
    let refused = format!("The download is refused by policy: rule `{rule}`, denial {denial}");
    let message = match explanation {
        Some(explanation) => format!("{refused}. {explanation}"),
        None => refused,
    };
    plain(StatusCode::FORBIDDEN, &message)
}

/// Unavailable on purpose, asked again after `retry_after`.
pub(super) fn undecided(message: &str, retry_after: Option<Duration>) -> Response {
    let mut response = plain(StatusCode::SERVICE_UNAVAILABLE, message);
    response.extensions_mut().insert(RefusedOnPurpose);
    if let Some(retry_after) = retry_after {
        let seconds = HeaderValue::from(retry_after.as_secs());
        response.headers_mut().insert(header::RETRY_AFTER, seconds);
    }
    response
}
