//! `/api/audit` and `/api/audit/export`: the audit record, read and exported as it stands, every
//! reference named as it is named now.

use std::sync::Arc;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::{Authorisation, PrincipalId};

use super::session::{Affordance, Problem};
use super::{AuditApi, cookie};
use crate::application::{
    self, AuditNames, AuditPage, AuditQuery, AuditReading, AuditReadingError, AuditRecords,
    NamedRecord, RecordPlace, RepositoryDirectory, Sessions,
};

pub const AUDIT: &str = "/api/audit";
pub const EXPORT: &str = "/api/audit/export";

type Shared<S, Z, R, N, D> = State<Arc<AuditApi<S, Z, R, N, D>>>;

#[derive(Deserialize, IntoParams)]
pub struct AuditFilters {
    /// A principal's exact name.
    #[param(example = "sam")]
    pub actor: Option<String>,
    /// `read`, `write`, `promote`, `administer`, `waive` or `set_policy`.
    pub action: Option<String>,
    /// `permitted` or `denied`.
    pub outcome: Option<String>,
    /// A repository's name, an artefact's digest, a principal's name or a waiver's id.
    pub target: Option<String>,
    /// Recorded at or after this moment, RFC 3339.
    pub from: Option<String>,
    /// Recorded before this moment, RFC 3339.
    pub to: Option<String>,
    /// The page to answer, as a previous answer's `next` names it.
    pub after: Option<String>,
}

/// A page of the audit record, newest first.
#[derive(Serialize, ToSchema)]
pub struct AuditRecordPageView {
    pub records: Vec<AuditRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Affordance>,
    /// Every record these filters select, as CSV.
    pub export: Affordance,
}

/// One record: references with the names they carry now, and enumerated codes.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecordView {
    pub id: uuid::Uuid,
    /// RFC 3339.
    pub recorded_at: String,
    pub actor: AuditRecordReference,
    pub authority: AuditRecordReference,
    pub delegation: Vec<AuditRecordReference>,
    /// The Vauban token the action was taken through, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<AuditRecordReference>,
    #[schema(example = "write")]
    pub action: String,
    /// What happened, from an enumerated set.
    #[schema(example = "manifest_deleted")]
    pub event: String,
    #[schema(example = "permitted")]
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<AuditRecordReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artefact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<AuditRecordReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiver: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reference: Option<String>,
    /// The package the event is about, as its ecosystem names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "@acme/left-pad")]
    pub package: Option<String>,
    /// The tag the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "latest")]
    pub tag: Option<String>,
    /// The version of the package the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "1.0.0")]
    pub version: Option<String>,
}

/// A reference, and the name it carries now; no name when nothing is named by it any more.
#[derive(Serialize, ToSchema)]
pub struct AuditRecordReference {
    pub id: uuid::Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl<S: Sessions, Z, R, N, D> AuditApi<S, Z, R, N, D> {
    async fn caller(&self, headers: &HeaderMap) -> Result<PrincipalId, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(Problem::session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(held)) => Ok(held.principal.id),
            Ok(None) => Err(Problem::session_required()),
            Err(_) => Err(unavailable()),
        }
    }
}

impl<S, Z, R, N, D> AuditApi<S, Z, R, N, D> {
    fn reading(&self) -> AuditReading<'_, R, N, D, Z> {
        AuditReading {
            records: &self.records,
            names: &self.names,
            directory: &self.directory,
            authorisation: &self.authorisation,
        }
    }
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "audit-unavailable",
        "The audit record is unavailable for now.",
    )
}

fn refused(error: AuditReadingError) -> Response {
    match error {
        AuditReadingError::NotAdministrator => Problem::new(
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        )
        .into_response(),
        AuditReadingError::Store(_) | AuditReadingError::Authorisation(_) => {
            unavailable().into_response()
        }
    }
}

fn bad_request(kind: &str, detail: &'static str) -> Problem {
    Problem::new(StatusCode::BAD_REQUEST, kind, detail)
}

fn moment(text: Option<&str>) -> Result<Option<OffsetDateTime>, Problem> {
    text.map(|text| OffsetDateTime::parse(text, &Rfc3339))
        .transpose()
        .map_err(|_| {
            bad_request(
                "not-a-moment",
                "Give a moment as RFC 3339, such as 2026-12-01T00:00:00Z.",
            )
        })
}

fn query_of(filters: &AuditFilters) -> Result<AuditQuery, Problem> {
    Ok(AuditQuery {
        actor: filters.actor.clone(),
        action: filters.action.clone(),
        outcome: filters.outcome.clone(),
        target: filters.target.clone(),
        from: moment(filters.from.as_deref())?,
        to: moment(filters.to.as_deref())?,
    })
}

/// The filters as a query string, in a stable order, to carry into `next` and `export`.
fn filter_string(filters: &AuditFilters) -> Vec<String> {
    [
        ("actor", &filters.actor),
        ("action", &filters.action),
        ("outcome", &filters.outcome),
        ("target", &filters.target),
        ("from", &filters.from),
        ("to", &filters.to),
    ]
    .into_iter()
    .filter_map(|(name, value)| {
        value
            .as_deref()
            .map(|value| format!("{name}={}", encoded(value)))
    })
    .collect()
}

fn href(path: &str, parameters: &[String]) -> String {
    match parameters.is_empty() {
        true => path.to_owned(),
        false => format!("{path}?{}", parameters.join("&")),
    }
}

/// Percent-encodes all but the characters a query value may carry bare.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

fn cursor_of(place: RecordPlace) -> String {
    let recorded_at = place
        .recorded_at
        .format(&Rfc3339)
        .expect("a recorded moment formats as RFC 3339");
    URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&(recorded_at, place.id)).expect("a moment and an id serialise"))
}

fn place_of(cursor: &str) -> Result<RecordPlace, Problem> {
    let not_a_page = || bad_request("not-a-page", "Follow the next page as an answer named it.");
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| not_a_page())?;
    let (recorded_at, id): (String, uuid::Uuid) =
        serde_json::from_slice(&bytes).map_err(|_| not_a_page())?;
    let recorded_at = OffsetDateTime::parse(&recorded_at, &Rfc3339).map_err(|_| not_a_page())?;
    Ok(RecordPlace { recorded_at, id })
}

fn reference(id: uuid::Uuid, name: Option<String>) -> AuditRecordReference {
    AuditRecordReference { id, name }
}

fn record_view(named: NamedRecord) -> AuditRecordView {
    let kept = named.kept;
    AuditRecordView {
        id: kept.id,
        recorded_at: kept
            .recorded_at
            .format(&Rfc3339)
            .expect("a recorded moment formats as RFC 3339"),
        actor: reference(kept.actor, named.actor),
        authority: reference(kept.authority, named.authority),
        delegation: kept
            .delegation
            .into_iter()
            .zip(named.delegation)
            .map(|(id, name)| reference(id, name))
            .collect(),
        token: kept.token.map(|id| reference(id, named.token)),
        action: kept.action,
        event: kept.code,
        outcome: kept.outcome,
        repository: kept.repository.map(|id| reference(id, named.repository)),
        artefact: kept.artefact,
        principal: kept.principal.map(|id| reference(id, named.principal)),
        waiver: kept.waiver,
        decision_reference: kept.decision_reference,
        package: kept.package,
        tag: kept.tag,
        version: kept.version,
    }
}

fn view(filters: &AuditFilters, page: AuditPage) -> AuditRecordPageView {
    let parameters = filter_string(filters);
    AuditRecordPageView {
        next: page.next.map(|place| {
            let mut continued = parameters.clone();
            continued.push(format!("after={}", cursor_of(place)));
            Affordance::get(href(AUDIT, &continued))
        }),
        export: Affordance::get(href(EXPORT, &parameters)),
        records: page.records.into_iter().map(record_view).collect(),
    }
}

/// A page of the audit record; only an install administrator may read it.
#[utoipa::path(
    get,
    operation_id = "read_audit_records",
    path = AUDIT,
    tag = "audit",
    params(AuditFilters),
    responses(
        (status = 200, description = "A page of the records the filters select, newest first", body = AuditRecordPageView),
        (status = 400, description = "A moment that is not RFC 3339, or not a page this answered", body = Problem,
         content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<S, Z, R, N, D>(
    State(api): Shared<S, Z, R, N, D>,
    headers: HeaderMap,
    Query(filters): Query<AuditFilters>,
) -> Response
where
    S: Sessions,
    Z: Authorisation,
    R: AuditRecords,
    N: AuditNames,
    D: RepositoryDirectory,
{
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let (query, after) = match (
        query_of(&filters),
        filters.after.as_deref().map(place_of).transpose(),
    ) {
        (Ok(query), Ok(after)) => (query, after),
        (Err(problem), _) | (_, Err(problem)) => return problem.into_response(),
    };
    match api.reading().page(caller, &query, after).await {
        Ok(page) => Json(view(&filters, page)).into_response(),
        Err(error) => refused(error),
    }
}

const CSV_COLUMNS: &str = "recorded_at,actor,token,authority,action,event,outcome,repository,\
                           artefact,principal,waiver,decision_reference,delegation,package,tag,version\r\n";

/// A field as CSV carries it: quoted when it holds a separator, a quote or a line break.
fn csv_field(value: &str) -> String {
    match value.contains([',', '"', '\r', '\n']) {
        true => format!("\"{}\"", value.replace('"', "\"\"")),
        false => value.to_owned(),
    }
}

/// A reference as the screen shows it: its name, or its id when nothing is named by it.
fn shown(reference: &AuditRecordReference) -> String {
    reference
        .name
        .clone()
        .unwrap_or_else(|| reference.id.to_string())
}

fn csv_row(record: AuditRecordView) -> String {
    let fields = [
        record.recorded_at,
        shown(&record.actor),
        record.token.as_ref().map(shown).unwrap_or_default(),
        shown(&record.authority),
        record.action,
        record.event,
        record.outcome,
        record.repository.as_ref().map(shown).unwrap_or_default(),
        record.artefact.unwrap_or_default(),
        record.principal.as_ref().map(shown).unwrap_or_default(),
        record
            .waiver
            .map(|waiver| waiver.to_string())
            .unwrap_or_default(),
        record.decision_reference.unwrap_or_default(),
        record
            .delegation
            .iter()
            .map(shown)
            .collect::<Vec<_>>()
            .join(" "),
        record.package.unwrap_or_default(),
        record.tag.unwrap_or_default(),
        record.version.unwrap_or_default(),
    ];
    let mut row = fields
        .iter()
        .map(|field| csv_field(field))
        .collect::<Vec<_>>()
        .join(",");
    row.push_str("\r\n");
    row
}

fn csv_rows(records: Vec<NamedRecord>) -> Bytes {
    Bytes::from(
        records
            .into_iter()
            .map(|record| csv_row(record_view(record)))
            .collect::<String>(),
    )
}

/// Every record the filters select, as CSV with the screen's columns and names, streamed page by
/// page; only an install administrator may export it.
#[utoipa::path(
    get,
    path = EXPORT,
    tag = "audit",
    params(AuditFilters),
    responses(
        (status = 200, description = "Every record the filters select, newest first", body = String,
         content_type = "text/csv"),
        (status = 400, description = "A moment that is not RFC 3339", body = Problem,
         content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn export<S, Z, R, N, D>(
    State(api): Shared<S, Z, R, N, D>,
    headers: HeaderMap,
    Query(filters): Query<AuditFilters>,
) -> Response
where
    S: Sessions + 'static,
    Z: Authorisation + 'static,
    R: AuditRecords + 'static,
    N: AuditNames + 'static,
    D: RepositoryDirectory + 'static,
{
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let query = match query_of(&filters) {
        Ok(query) => query,
        Err(problem) => return problem.into_response(),
    };
    let first = match api.reading().page(caller, &query, None).await {
        Ok(first) => first,
        Err(error) => return refused(error),
    };
    let head = stream::iter([
        Ok(Bytes::from_static(CSV_COLUMNS.as_bytes())),
        Ok(csv_rows(first.records)),
    ]);
    let rest = stream::unfold(first.next, move |after| {
        let (api, query) = (api.clone(), query.clone());
        async move {
            let page = api.reading().page(caller, &query, Some(after?)).await;
            Some(match page {
                Ok(page) => (Ok(csv_rows(page.records)), page.next),
                Err(error) => (Err(std::io::Error::other(error)), None),
            })
        }
    });
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"audit.csv\"",
            ),
        ],
        Body::from_stream(head.chain(rest)),
    )
        .into_response()
}
