//! `npm audit`'s bulk advisories request: the advisories affecting each version it names.

use std::collections::BTreeMap;
use std::io::Read;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};
use vauban_intel_contract::{AskedPackage, PackageAdvisory};

use super::npm::{error, unavailable};
use crate::application::port::NpmAdvisories;
use crate::domain::{told_severity, vulnerable_versions};

/// The largest audit read, once inflated.
pub const MAX_AUDIT_BYTES: usize = 4 * 1024 * 1024;

/// The most versions one audit may name, all its packages together.
pub const MAX_AUDIT_VERSIONS: usize = 10_000;

/// Why an audit was not read.
enum Unread {
    TooLarge,
    NotGzip,
    NotNamesAndVersions,
}

impl Unread {
    fn answer(self) -> Response {
        match self {
            Self::TooLarge => error(StatusCode::PAYLOAD_TOO_LARGE, "The audit is too large"),
            Self::NotGzip => error(StatusCode::BAD_REQUEST, "The audit is not gzip"),
            Self::NotNamesAndVersions => error(
                StatusCode::BAD_REQUEST,
                "An audit names packages and their versions",
            ),
        }
    }
}

pub(super) async fn audit(
    advisories: &impl NpmAdvisories,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let asked = match asked(headers, body).await {
        Ok(asked) => asked,
        Err(unread) => return unread.answer(),
    };
    match advisories.affecting(&asked).await {
        Ok(affecting) => Json(answer(affecting.into_iter().collect())).into_response(),
        Err(failed) => {
            tracing::error!(error = %failed, "the advisories failed an npm audit");
            unavailable()
        }
    }
}

/// The packages and versions an audit names, read within its bounds.
async fn asked(headers: &HeaderMap, body: Body) -> Result<Vec<AskedPackage>, Unread> {
    let sent = to_bytes(body, MAX_AUDIT_BYTES)
        .await
        .map_err(|_| Unread::TooLarge)?;
    let document = match is_gzipped(headers) {
        true => inflated(&sent).ok_or(Unread::NotGzip)?,
        false => sent.to_vec(),
    };
    if document.len() > MAX_AUDIT_BYTES {
        return Err(Unread::TooLarge);
    }
    let named: BTreeMap<String, Vec<String>> =
        serde_json::from_slice(&document).map_err(|_| Unread::NotNamesAndVersions)?;
    if named.values().map(Vec::len).sum::<usize>() > MAX_AUDIT_VERSIONS {
        return Err(Unread::TooLarge);
    }
    Ok(named
        .into_iter()
        .map(|(name, versions)| AskedPackage { name, versions })
        .collect())
}

fn is_gzipped(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"gzip"))
}

/// `sent` inflated, at most one byte past the largest audit read.
fn inflated(sent: &[u8]) -> Option<Vec<u8>> {
    let mut document = Vec::new();
    GzDecoder::new(sent)
        .take(MAX_AUDIT_BYTES as u64 + 1)
        .read_to_end(&mut document)
        .ok()?;
    Some(document)
}

/// Each package's advisories as npm reads them, the packages none affects left out.
fn answer(affecting: BTreeMap<String, Vec<PackageAdvisory>>) -> Value {
    let packages: Map<String, Value> = affecting
        .into_iter()
        .filter_map(|(name, advisories)| {
            let listed: Vec<Value> = advisories.iter().filter_map(advisory).collect();
            (!listed.is_empty()).then_some((name, Value::Array(listed)))
        })
        .collect();
    Value::Object(packages)
}

fn advisory(advisory: &PackageAdvisory) -> Option<Value> {
    let Some(vulnerable_versions) = vulnerable_versions(&advisory.ranges) else {
        tracing::warn!(advisory = %advisory.id, "an advisory's range is not one npm reads");
        return None;
    };
    let (severity, note) = told_severity(advisory.severity.as_deref());
    let title = match note {
        Some(note) => format!("{} ({note})", advisory.title),
        None => advisory.title.clone(),
    };
    let mut listed = json!({
        "id": advisory.id,
        "title": title,
        "severity": severity,
        "vulnerable_versions": vulnerable_versions,
    });
    if let Some(url) = &advisory.url {
        listed["url"] = json!(url);
    }
    Some(listed)
}
