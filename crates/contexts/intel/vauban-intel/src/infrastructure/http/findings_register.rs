//! `/api/findings`: the findings register, each advisory with the holdings it reaches, the released
//! among them and those a waiver in force suppresses, most released first, a page at a time, across
//! the install for whoever administers it and across the repositories they may read for anyone else.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_long_reads::stopped;
use vauban_policy_contract::WaiversInForce;
use vauban_registry::contract::{ArtefactHoldings, ReadableAuthorities};

use super::advisory_feeds::{caller, instant, problem};
use super::affected::AFFECTED;
use crate::application::port::{
    FeedsNoLongerSynced, FindingsAccess, FindingsRegister, RegisterCursor, RegisterFilter,
    RegisterTotal,
};
use crate::application::{RegisterPage, findings_register, register_total};
use crate::contract::{BaseScore, CurrentAdvisorySet};

pub const FINDINGS_REGISTER: &str = "/api/findings";
pub const FINDINGS_TOTAL: &str = "/api/findings/total";

/// What the register is read from, and who is calling.
pub struct FindingsRegisterApi<A, U, R, H, W, V, F, S> {
    access: A,
    authorities: U,
    register: R,
    holdings: H,
    waivers: W,
    advisory_sets: V,
    feeds: F,
    sessions: S,
}

impl<A, U, R, H, W, V, F, S> FindingsRegisterApi<A, U, R, H, W, V, F, S> {
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one thing the register is read from"
    )]
    pub fn new(
        access: A,
        authorities: U,
        register: R,
        holdings: H,
        waivers: W,
        advisory_sets: V,
        feeds: F,
        sessions: S,
    ) -> Self {
        Self {
            access,
            authorities,
            register,
            holdings,
            waivers,
            advisory_sets,
            feeds,
            sessions,
        }
    }
}

type Shared<A, U, R, H, W, V, F, S> = State<Arc<FindingsRegisterApi<A, U, R, H, W, V, F, S>>>;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RegisterQuery {
    /// The page to read, as a previous answer's `next` names it.
    after: Option<String>,
}

/// Which advisories of the register are read; every one when none is named.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct FilterQuery {
    /// Only the advisories a feed states this severity of, one of the page's `severities`.
    severity: Option<String>,
    /// Only the advisories a fix is published for in what the caller may read, or only those none
    /// is published for there.
    fix_available: Option<bool>,
    /// Only the advisories reaching a released holding.
    released_only: Option<bool>,
}

impl FilterQuery {
    fn filter(self) -> RegisterFilter {
        RegisterFilter {
            severity: self.severity,
            is_fix_available: self.fix_available,
            is_released_only: self.released_only.unwrap_or(false),
        }
    }
}

/// A page of the register, and how to read the next.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingsRegisterView {
    /// The advisory set the findings were matched against.
    #[schema(example = 12)]
    advisory_set: i64,
    /// When the oldest feed's advisories are from; absent where no feed is synced.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-12-10T11:46:00Z")]
    refreshed_at: Option<String>,
    advisories: Vec<RegisteredAdvisoryView>,
    /// The severities the register may be read by: those the feeds state of its advisories.
    #[schema(example = json!(["CRITICAL", "HIGH"]))]
    severities: Vec<String>,
    /// What the register counts across every page, through the same filters.
    total: Affordance,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
}

/// What the register counts across every page.
#[derive(Debug, Serialize, ToSchema)]
pub struct FindingsTotalView {
    #[schema(example = 128)]
    advisories: u64,
    /// The holdings any of them reaches, each once; only the released when `releasedOnly`.
    #[schema(example = 412)]
    holdings: u64,
}

/// An advisory found in at least one artefact.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredAdvisoryView {
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    advisory: String,
    #[schema(example = "GHSA")]
    feed: String,
    /// False where the feed is no longer synced: the advisory still counts in verdicts, and nothing
    /// updates it.
    is_feed_synced: bool,
    /// As the feed states it; absent when it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "HIGH")]
    severity: Option<String>,
    /// The highest CVSS base score it states; absent when it states none, or until it is scored.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 7.5)]
    score: Option<f64>,
    /// Whether it states a score; absent until the score is read.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_score_stated: Option<bool>,
    /// A version that fixes it is published for a component the caller may read of.
    is_fix_available: bool,
    /// The holdings of an artefact it is found in.
    #[schema(example = 12)]
    affected_holdings: u64,
    /// Of those, the holdings in a repository declared immutable.
    #[schema(example = 3)]
    released: u64,
    /// The released holdings in which a waiver in force suppresses every finding of it.
    #[schema(example = 1)]
    waived: u64,
    /// The advisory set in force when it first reached a holding the caller may read; absent when
    /// that was before Vauban kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 12)]
    first_found_in: Option<i64>,
    links: RegisteredAdvisoryLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisteredAdvisoryLinks {
    /// What the advisory affects, artefact by artefact, among what the caller may read.
    affected: Affordance,
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[utoipa::path(
    get,
    path = FINDINGS_REGISTER,
    operation_id = "read_findings_register",
    tag = "findings",
    params(FilterQuery, RegisterQuery),
    responses(
        (status = 200, description = "A page of the advisories reaching a holding the caller may read, most released first", body = FindingsRegisterView),
        (status = 400, description = "A page that was not offered", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 503, description = "The register cannot be read for now", body = super::advisory_feeds::Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<A, U, R, H, W, V, F, S>(
    State(api): Shared<A, U, R, H, W, V, F, S>,
    Query(filter): Query<FilterQuery>,
    Query(query): Query<RegisterQuery>,
    headers: HeaderMap,
) -> Response
where
    A: FindingsAccess,
    U: ReadableAuthorities,
    R: FindingsRegister,
    H: ArtefactHoldings,
    W: WaiversInForce,
    V: CurrentAdvisorySet,
    F: FeedsNoLongerSynced,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return session_required(),
        Err(()) => return unavailable(),
    };
    let after = match query.after.as_deref().map(cursor_from) {
        None => None,
        Some(Some(after)) => Some(after),
        Some(None) => return unknown_page(),
    };
    let filter = filter.filter();
    let page = findings_register(
        &api.access,
        &api.authorities,
        &api.register,
        &api.holdings,
        &api.waivers,
        &api.advisory_sets,
        &api.feeds,
        &caller,
        &filter,
        after.as_ref(),
        PAGE,
        OffsetDateTime::now_utc(),
    )
    .await;
    match page {
        Ok(page) => Json(view_of(page, &filter)).into_response(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

#[utoipa::path(
    get,
    path = FINDINGS_TOTAL,
    operation_id = "read_findings_total",
    tag = "findings",
    params(FilterQuery),
    responses(
        (status = 200, description = "What the register the caller may read counts across every page", body = FindingsTotalView),
        (status = 401, description = "No session", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 503, description = "The register cannot be read for now", body = super::advisory_feeds::Problem, content_type = "application/problem+json")
    )
)]
pub async fn total<A, U, R, H, W, V, F, S>(
    State(api): Shared<A, U, R, H, W, V, F, S>,
    Query(filter): Query<FilterQuery>,
    headers: HeaderMap,
) -> Response
where
    A: FindingsAccess,
    U: ReadableAuthorities,
    R: FindingsRegister,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return session_required(),
        Err(()) => return unavailable(),
    };
    let total = register_total(
        &api.access,
        &api.authorities,
        &api.register,
        &caller,
        &filter.filter(),
    )
    .await;
    match total {
        Ok(RegisterTotal {
            advisories,
            holdings,
        }) => Json(FindingsTotalView {
            advisories,
            holdings,
        })
        .into_response(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

/// The advisories a page holds.
const PAGE: usize = 50;

fn view_of(page: RegisterPage, filter: &RegisterFilter) -> FindingsRegisterView {
    FindingsRegisterView {
        advisory_set: page.advisory_set,
        refreshed_at: page.refreshed_at.map(instant),
        advisories: page
            .advisories
            .into_iter()
            .map(|registered| RegisteredAdvisoryView {
                links: RegisteredAdvisoryLinks {
                    affected: Affordance {
                        method: "GET",
                        href: AFFECTED.replace("{id}", &registered.found.advisory),
                    },
                },
                advisory: registered.found.advisory,
                is_feed_synced: !page.feeds_no_longer_synced.contains(&registered.found.feed),
                feed: registered.found.feed,
                severity: registered.found.severity,
                score: registered.found.scoring.stated().map(BaseScore::value),
                is_score_stated: registered.found.scoring.is_stated(),
                is_fix_available: registered.found.is_fix_available,
                affected_holdings: registered.found.affected,
                released: registered.found.released,
                waived: registered.waived,
                first_found_in: registered.found.first_found_in,
            })
            .collect(),
        severities: page.severities,
        total: Affordance {
            method: "GET",
            href: address(FINDINGS_TOTAL, filter, None),
        },
        next: page.next.map(|after| Affordance {
            method: "GET",
            href: address(FINDINGS_REGISTER, filter, Some(&after)),
        }),
    }
}

/// `path` with the same filters, reading after `after`.
fn address(path: &str, filter: &RegisterFilter, after: Option<&RegisterCursor>) -> String {
    let parameters: Vec<String> = [
        filter
            .severity
            .as_deref()
            .map(|severity| format!("severity={}", encoded(severity))),
        filter
            .is_fix_available
            .map(|is_available| format!("fixAvailable={is_available}")),
        filter
            .is_released_only
            .then(|| "releasedOnly=true".to_owned()),
        after.map(|after| format!("after={}", cursor_of(after))),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parameters.is_empty() {
        return path.to_owned();
    }
    format!("{path}?{}", parameters.join("&"))
}

/// Percent-encodes all but the characters a query value may carry bare.
pub(super) fn encoded(value: &str) -> String {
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

fn cursor_of(after: &RegisterCursor) -> String {
    let fields = [
        after.released.to_string(),
        after.affected.to_string(),
        after.feed.clone(),
        after.advisory.clone(),
    ];
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).expect("strings serialise"))
}

/// The cursor a `next` named; none for anything this did not offer.
fn cursor_from(text: &str) -> Option<RegisterCursor> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    let [released, affected, feed, advisory]: [String; 4] = serde_json::from_slice(&bytes).ok()?;
    Some(RegisterCursor {
        released: released.parse().ok()?,
        affected: affected.parse().ok()?,
        feed,
        advisory,
    })
}

fn session_required() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:session-required",
        "Sign in to read the findings.",
    )
}

fn unknown_page() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "urn:vauban:problem:page-unknown",
        "This page of the findings was not offered.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:findings-unavailable",
        "The findings cannot be read for now.",
    )
}

pub fn findings_register_router<A, U, R, H, W, V, F, S>(
    api: FindingsRegisterApi<A, U, R, H, W, V, F, S>,
) -> Router
where
    A: FindingsAccess + 'static,
    U: ReadableAuthorities + 'static,
    R: FindingsRegister + 'static,
    H: ArtefactHoldings + 'static,
    W: WaiversInForce + 'static,
    V: CurrentAdvisorySet + 'static,
    F: FeedsNoLongerSynced + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(FINDINGS_REGISTER, get(read::<A, U, R, H, W, V, F, S>))
        .route(FINDINGS_TOTAL, get(total::<A, U, R, H, W, V, F, S>))
        .with_state(Arc::new(api))
}
