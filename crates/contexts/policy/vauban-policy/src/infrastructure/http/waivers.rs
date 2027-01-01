//! `/api/waivers`: the register an auditor asks for, and granting a waiver with what it would
//! suppress.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;
use vauban_identity_contract::{Audit, Authorisation, Caller, PrincipalId, Sessions};
use vauban_intel::contract::{AdvisoryRecords, ArtefactFindings};

use super::denials::{Affordance, Problem, session_required};
use crate::application::port::{
    RepositoryNames, WaiverAccess, WaiverListing, WaiverPlace, WaiverRegister, Waivers,
};
use crate::application::{
    self, RegisterError, VisibleWaiver, WaiverError, authority_named, readable_waiver,
    readable_waivers, suppressed_findings, waivable_repositories,
};
use crate::domain::{InvalidWaiver, Waiver, WaiverEnd, WaiverRequest, WaiverScope, WaiverStanding};

pub const WAIVERS: &str = "/api/waivers";
pub const WAIVER: &str = "/api/waivers/{id}";
pub const CONSEQUENCES: &str = "/api/waiver-consequences";

/// The most records a waiver names in an answer.
const RECORDS: usize = 10;

/// What the waiver routes answer from.
pub struct WaiversApi<W, A, N, F, Z, U, S> {
    waivers: W,
    access: A,
    names: N,
    findings: F,
    authorisation: Z,
    audit: U,
    sessions: S,
}

impl<W, A, N, F, Z, U, S> WaiversApi<W, A, N, F, Z, U, S> {
    pub fn new(
        waivers: W,
        access: A,
        names: N,
        findings: F,
        authorisation: Z,
        audit: U,
        sessions: S,
    ) -> Self {
        Self {
            waivers,
            access,
            names,
            findings,
            authorisation,
            audit,
            sessions,
        }
    }
}

type Shared<W, A, N, F, Z, U, S> = State<Arc<WaiversApi<W, A, N, F, Z, U, S>>>;

/// What a waiver suppresses its advisory within; the finding itself by default.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ScopeView {
    Finding { artefact: String, component: String },
    Artefact { artefact: String },
    Repository { repository: String },
    Component { component: String },
}

impl From<WaiverScope> for ScopeView {
    fn from(scope: WaiverScope) -> Self {
        match scope {
            WaiverScope::Finding {
                artefact,
                component,
            } => Self::Finding {
                artefact,
                component,
            },
            WaiverScope::Artefact { artefact } => Self::Artefact { artefact },
            WaiverScope::Repository { repository } => Self::Repository { repository },
            WaiverScope::Component { component } => Self::Component { component },
        }
    }
}

impl From<ScopeView> for WaiverScope {
    fn from(scope: ScopeView) -> Self {
        match scope {
            ScopeView::Finding {
                artefact,
                component,
            } => Self::Finding {
                artefact,
                component,
            },
            ScopeView::Artefact { artefact } => Self::Artefact { artefact },
            ScopeView::Repository { repository } => Self::Repository { repository },
            ScopeView::Component { component } => Self::Component { component },
        }
    }
}

/// Where a waiver stands now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StandingView {
    InForce,
    /// In force, and lapsing within seven days.
    Expiring,
    /// Past its expiry; it no longer suppresses.
    Expired,
    Revoked,
    Lapsed,
}

/// A registered waiver.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaiverView {
    pub id: Uuid,
    #[schema(example = "CVE-2026-1234")]
    pub advisory: String,
    /// The records the advisory named when it was granted, which the findings it covers carry.
    pub records: Vec<String>,
    /// Whether it also covers the records that come from the advisory alone, published before it was
    /// granted or after.
    pub covers_upstream: bool,
    pub scope: ScopeView,
    /// The repository it was granted in; null once the registry no longer declares it.
    pub repository: Option<String>,
    pub justification: String,
    /// RFC 3339.
    pub granted_at: String,
    /// RFC 3339.
    pub expires_at: String,
    pub standing: StandingView,
    /// When it was revoked or lapsed; RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Present while it is in force and the caller may waive in its repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke: Option<Affordance>,
}

/// `POST` a waiver, expiring by the latest day one may last to.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GrantAffordance {
    #[schema(example = "POST")]
    pub method: &'static str,
    #[schema(example = "/api/waivers")]
    pub href: &'static str,
    /// The latest day the waiver may expire on.
    #[schema(format = Date, example = "2027-01-05")]
    pub latest_expiry: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WaiversAffordances {
    /// Present when the caller may waive in some repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<GrantAffordance>,
    /// What a waiver would suppress, asked before granting it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consequence: Option<Affordance>,
    /// The waivers that have ended, from their first page.
    pub ended: Affordance,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct WaiversQuery {
    /// The waivers that have ended, when `true`, rather than those in force.
    #[serde(default)]
    pub ended: bool,
    /// The page to answer, as a previous answer's `next` names it.
    pub after: Option<String>,
}

impl WaiversQuery {
    fn listing(&self) -> WaiverListing {
        if self.ended {
            WaiverListing::Ended
        } else {
            WaiverListing::InForce
        }
    }
}

/// A page of the waivers the caller may read, those in force by expiry or those ended from the
/// last, and where it may grant one.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaiversView {
    pub waivers: Vec<WaiverView>,
    /// Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Affordance>,
    /// How many are in force, across every page.
    #[schema(example = 12)]
    pub in_force_count: i64,
    /// How many have ended, across every page.
    #[schema(example = 3)]
    pub ended_count: i64,
    /// The repositories the caller may waive in.
    pub grantable: Vec<String>,
    pub affordances: WaiversAffordances,
}

/// A waiver to grant: justified, expiring, in a repository the caller may waive in.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GrantWaiver {
    #[schema(example = "CVE-2026-1234")]
    pub advisory: String,
    pub scope: ScopeView,
    #[schema(example = "team-a/api")]
    pub repository: String,
    pub justification: String,
    /// RFC 3339; within the longest a waiver may last.
    #[schema(example = "2027-01-05T12:00:00Z")]
    pub expires_at: String,
}

/// A waiver considered, before it is granted.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ConsiderWaiver {
    #[schema(example = "CVE-2026-1234")]
    pub advisory: String,
    pub scope: ScopeView,
    #[schema(example = "team-a/api")]
    pub repository: String,
}

/// What a waiver would cover and suppress.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConsequenceView {
    /// The records the waiver would cover, which the findings it suppresses carry: every one found
    /// in what it waives, and up to ten others.
    pub covers: Vec<CoveredRecordView>,
    /// How many more records it would cover than `covers` names.
    pub more_covered: usize,
    /// The advisories found in what it waives that it would not cover, since they concern other
    /// CVEs too: each is waived by its own id. Absent for a scope broader than an artefact, whose
    /// findings are not read yet.
    #[schema(example = json!(["DSA-5000-1"]))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaves_out: Option<Vec<String>>,
    /// Absent for a scope broader than an artefact, whose findings are not counted yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed_findings: Option<usize>,
}

/// A record a waiver would cover, and every id it stands for: waiving one of them covers the
/// others too.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CoveredRecordView {
    #[schema(example = "GHSA-2026-aaaa-bbbb")]
    pub record: String,
    pub also_known_as: Vec<String>,
}

fn problem(status: StatusCode, kind: &str, detail: impl Into<String>) -> Response {
    let body = Problem {
        kind: format!("urn:vauban:problem:{kind}"),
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

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "waivers-unavailable",
        "Waivers cannot be read or changed for now.",
    )
}

fn refused() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "waive-refused",
        "You may not waive in that repository.",
    )
}

fn unknown_repository() -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "repository-unknown",
        "No declared repository has that name.",
    )
}

fn register_refusal(error: RegisterError) -> Response {
    match error {
        RegisterError::UnknownRepository(_) => unknown_repository(),
        RegisterError::NotWaivable => refused(),
        RegisterError::UnknownAdvisory(advisory) => unknown_advisory(&advisory),
        RegisterError::NotWhole(InvalidWaiver::SharedRecord {
            advisory,
            records,
            others,
        }) => shared_record(&advisory, &records, &others),
        RegisterError::NotWhole(_) | RegisterError::Unavailable(_) => unavailable(),
    }
}

/// A waiver of `advisory`, as it was typed, that names no advisory any feed keeps.
fn unknown_advisory(advisory: &str) -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "waiver-advisory-unknown",
        format!("No feed knows {advisory}. Check the id, or wait for the next feed sync."),
    )
}

/// A waiver asked by one CVE of a record that stands for others too, which it would accept as well.
fn shared_record(advisory: &str, records: &[String], others: &[String]) -> Response {
    let records = listed(records);
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "waiver-advisory-shared",
        format!(
            "{advisory} is kept under {records}, which also stands for {}. \
             Waive {records} to accept them all.",
            listed(others)
        ),
    )
}

/// The first [`RECORDS`] of `ids` as a sentence lists them, and how many more there are.
fn listed(ids: &[String]) -> String {
    let (named, unnamed) = ids.split_at(ids.len().min(RECORDS));
    let mut parts = named.to_vec();
    if !unnamed.is_empty() {
        parts.push(format!("{} more", unnamed.len()));
    }
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, before)) => format!("{} and {last}", before.join(", ")),
        None => String::new(),
    }
}

fn waiver_refusal(error: WaiverError) -> Response {
    match error {
        WaiverError::Refused => refused(),
        WaiverError::Invalid(InvalidWaiver::Unjustified) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "waiver-unjustified",
            "A waiver needs a justification.",
        ),
        WaiverError::Invalid(InvalidWaiver::BeyondCap) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "waiver-beyond-cap",
            "A waiver may last 90 days at most.",
        ),
        WaiverError::Invalid(InvalidWaiver::AlreadyExpired) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "waiver-already-expired",
            "A waiver must expire in the future.",
        ),
        WaiverError::Invalid(InvalidWaiver::SharedRecord {
            advisory,
            records,
            others,
        }) => shared_record(&advisory, &records, &others),
        _ => unavailable(),
    }
}

fn instant(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .expect("a kept instant renders as RFC 3339")
}

fn view(visible: VisibleWaiver, now: OffsetDateTime) -> WaiverView {
    let standing = visible.registered.standing(now);
    let waiver = visible.registered.waiver;
    let (standing, ended_at) = match standing {
        WaiverStanding::InForce => (StandingView::InForce, None),
        WaiverStanding::Expiring => (StandingView::Expiring, None),
        WaiverStanding::Expired => (StandingView::Expired, None),
        WaiverStanding::Ended(WaiverEnd::Revoked { at }) => (StandingView::Revoked, Some(at)),
        WaiverStanding::Ended(WaiverEnd::Lapsed { at }) => (StandingView::Lapsed, Some(at)),
    };
    WaiverView {
        revoke: visible.may_revoke.then(|| Affordance {
            method: "DELETE",
            href: WAIVER.replace("{id}", &waiver.id.to_string()),
        }),
        id: waiver.id,
        advisory: waiver.advisory,
        records: waiver.records,
        covers_upstream: waiver.covers_upstream,
        scope: waiver.scope.into(),
        repository: visible.repository,
        justification: waiver.justification,
        granted_at: instant(waiver.granted_at),
        expires_at: instant(waiver.expires_at),
        standing,
        ended_at: ended_at.map(instant),
    }
}

/// The session's caller; anonymous without a live session. `None` when identity cannot say.
async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Option<Caller> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Some(Caller::anonymous());
    };
    let caller = sessions.caller(cookies).await.ok()?;
    Some(caller.unwrap_or_else(Caller::anonymous))
}

fn not_a_page() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "not-a-page",
        "Follow the next page as an answer named it.",
    )
}

fn cursor_of(place: WaiverPlace) -> String {
    format!("{}.{}", place.at.unix_timestamp_nanos(), place.id)
}

/// The place a `next` named; none for anything this did not offer.
fn place_from(cursor: &str) -> Option<WaiverPlace> {
    let (nanos, id) = cursor.split_once('.')?;
    Some(WaiverPlace {
        at: OffsetDateTime::from_unix_timestamp_nanos(nanos.parse().ok()?).ok()?,
        id: id.parse().ok()?,
    })
}

fn page_address(listing: WaiverListing, place: WaiverPlace) -> String {
    let after = cursor_of(place);
    match listing {
        WaiverListing::InForce => format!("{WAIVERS}?after={after}"),
        WaiverListing::Ended => format!("{WAIVERS}?ended=true&after={after}"),
    }
}

/// A page of the waivers the caller may read, and where it may grant one.
#[utoipa::path(
    get,
    path = WAIVERS,
    tag = "waivers",
    params(WaiversQuery),
    responses(
        (status = 200, description = "A page of the register as the caller may read it", body = WaiversView),
        (status = 400, description = "Not a page this answered", body = Problem,
         content_type = "application/problem+json"),
        (status = 401, description = "No live session", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn register<W, A, N, F, Z, U, S>(
    State(api): Shared<W, A, N, F, Z, U, S>,
    Query(query): Query<WaiversQuery>,
    headers: HeaderMap,
) -> Response
where
    W: WaiverRegister,
    A: WaiverAccess,
    N: RepositoryNames,
    S: Sessions,
{
    let Some(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    if caller.principal() == PrincipalId::ANONYMOUS {
        return session_required();
    }
    let after = match query.after.as_deref().map(place_from) {
        Some(None) => return not_a_page(),
        after => after.flatten(),
    };
    let now = OffsetDateTime::now_utc();
    let listing = query.listing();
    let page = readable_waivers(
        &api.waivers,
        &api.access,
        &api.names,
        &caller,
        listing,
        now,
        after,
    )
    .await;
    let grantable = waivable_repositories(&api.access, &api.names, &caller).await;
    let (Ok(page), Ok(grantable)) = (page, grantable) else {
        return unavailable();
    };
    let may_grant = !grantable.is_empty();
    Json(WaiversView {
        next: page.next.map(|place| Affordance {
            method: "GET",
            href: page_address(listing, place),
        }),
        in_force_count: page.counts.in_force,
        ended_count: page.counts.ended,
        waivers: page
            .waivers
            .into_iter()
            .map(|waiver| view(waiver, now))
            .collect(),
        grantable,
        affordances: WaiversAffordances {
            grant: may_grant.then(|| GrantAffordance {
                method: "POST",
                href: WAIVERS,
                latest_expiry: Waiver::latest_expiry(now).to_string(),
            }),
            consequence: may_grant.then(|| Affordance {
                method: "POST",
                href: CONSEQUENCES.to_owned(),
            }),
            ended: Affordance {
                method: "GET",
                href: format!("{WAIVERS}?ended=true"),
            },
        },
    })
    .into_response()
}

/// Grants a waiver, audited; justification and expiry are required.
#[utoipa::path(
    post,
    path = WAIVERS,
    tag = "waivers",
    request_body = GrantWaiver,
    responses(
        (status = 201, description = "Granted", body = WaiverView),
        (status = 403, description = "The caller may not waive in that repository", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "Unjustified, beyond the cap, already expired, in no \
         declared repository, or named by one CVE of a record standing for others", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn grant<W, A, N, F, Z, U, S>(
    State(api): Shared<W, A, N, F, Z, U, S>,
    headers: HeaderMap,
    Json(asked): Json<GrantWaiver>,
) -> Response
where
    W: Waivers + WaiverRegister,
    A: WaiverAccess,
    N: RepositoryNames,
    F: AdvisoryRecords,
    Z: Authorisation,
    U: Audit,
    S: Sessions,
{
    let Some(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(expires_at) = OffsetDateTime::parse(&asked.expires_at, &Rfc3339) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "waiver-expiry-unreadable",
            "The expiry is not an RFC 3339 instant.",
        );
    };
    let authority = match authority_named(&api.names, &asked.repository).await {
        Ok(authority) => authority,
        Err(error) => return register_refusal(error),
    };
    let advisory = asked.advisory.clone();
    let request = WaiverRequest {
        advisory: asked.advisory,
        scope: asked.scope.into(),
        authority,
        justification: asked.justification,
        expires_at,
    };
    let now = OffsetDateTime::now_utc();
    let granted = application::grant_waiver(
        &api.authorisation,
        &api.audit,
        &api.waivers,
        &api.findings,
        caller.principal(),
        request,
        now,
    )
    .await;
    let id = match granted {
        Ok(id) => id,
        Err(WaiverError::Invalid(InvalidWaiver::UnknownAdvisory)) => {
            return unknown_advisory(&advisory);
        }
        Err(error) => return waiver_refusal(error),
    };
    match readable_waiver(&api.waivers, &api.access, &api.names, &caller, id).await {
        Ok(Some(waiver)) => (StatusCode::CREATED, Json(view(waiver, now))).into_response(),
        Ok(None) | Err(_) => unavailable(),
    }
}

/// Revokes a waiver in force, audited; it stays registered as revoked.
#[utoipa::path(
    delete,
    path = WAIVER,
    operation_id = "revoke_waiver",
    tag = "waivers",
    params(("id" = Uuid, Path, description = "The waiver")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 403, description = "The caller may not waive in its repository", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No waiver in force the caller may read has that id",
         body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn revoke<W, A, N, F, Z, U, S>(
    State(api): Shared<W, A, N, F, Z, U, S>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response
where
    W: Waivers + WaiverRegister,
    A: WaiverAccess,
    N: RepositoryNames,
    Z: Authorisation,
    U: Audit,
    S: Sessions,
{
    let Some(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(visible) = readable_waiver(&api.waivers, &api.access, &api.names, &caller, id).await
    else {
        return unavailable();
    };
    let Some(waiver) = visible.filter(|waiver| waiver.registered.ended.is_none()) else {
        return problem(
            StatusCode::NOT_FOUND,
            "waiver-unknown",
            "No waiver in force you may read has that id.",
        );
    };
    let revoked = application::revoke_waiver(
        &api.authorisation,
        &api.audit,
        &api.waivers,
        caller.principal(),
        id,
        waiver.registered.waiver.authority,
        OffsetDateTime::now_utc(),
    )
    .await;
    match revoked {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => waiver_refusal(error),
    }
}

/// What a waiver would cover and how many findings it would suppress, asked before granting it.
#[utoipa::path(
    post,
    path = CONSEQUENCES,
    tag = "waivers",
    request_body = ConsiderWaiver,
    responses(
        (status = 200, description = "The records it would cover and the findings it would suppress",
         body = ConsequenceView),
        (status = 403, description = "The caller may not waive in that repository", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "No declared repository has that name, no feed knows the \
         advisory, or it is one CVE of a record standing for others", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn consequence<W, A, N, F, Z, U, S>(
    State(api): Shared<W, A, N, F, Z, U, S>,
    headers: HeaderMap,
    Json(asked): Json<ConsiderWaiver>,
) -> Response
where
    A: WaiverAccess,
    N: RepositoryNames,
    F: ArtefactFindings + AdvisoryRecords,
    S: Sessions,
{
    let Some(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let authority = match authority_named(&api.names, &asked.repository).await {
        Ok(authority) => authority,
        Err(error) => return register_refusal(error),
    };
    let scope = WaiverScope::from(asked.scope);
    let counted = suppressed_findings(
        &api.findings,
        &api.access,
        &caller,
        authority,
        &asked.advisory,
        &scope,
    )
    .await;
    match counted {
        Ok(consequence) => Json(ConsequenceView {
            covers: consequence
                .covers
                .into_iter()
                .map(|named| CoveredRecordView {
                    record: named.id,
                    also_known_as: named.aliases,
                })
                .collect(),
            more_covered: consequence.more_covered,
            leaves_out: consequence.leaves_out,
            suppressed_findings: consequence.suppressed_findings,
        })
        .into_response(),
        Err(error) => register_refusal(error),
    }
}

pub fn waivers_router<W, A, N, F, Z, U, S>(api: WaiversApi<W, A, N, F, Z, U, S>) -> Router
where
    W: Waivers + WaiverRegister + 'static,
    A: WaiverAccess + 'static,
    N: RepositoryNames + 'static,
    F: ArtefactFindings + AdvisoryRecords + 'static,
    Z: Authorisation + 'static,
    U: Audit + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(
            WAIVERS,
            get(register::<W, A, N, F, Z, U, S>).post(grant::<W, A, N, F, Z, U, S>),
        )
        .route(WAIVER, delete(revoke::<W, A, N, F, Z, U, S>))
        .route(CONSEQUENCES, post(consequence::<W, A, N, F, Z, U, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(register, grant, revoke, consequence),
    tags((name = "waivers", description = "The waiver register, and granting a waiver with what it would suppress."))
)]
struct WaiversDocument;

/// The waiver routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    WaiversDocument::openapi()
}
