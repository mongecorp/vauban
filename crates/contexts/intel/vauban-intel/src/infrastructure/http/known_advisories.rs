//! `/api/advisories`: every advisory kept, found in an artefact or not, the last modified first, a
//! page at a time, each with the holdings it reaches among those the caller may read.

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
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_long_reads::stopped;
use vauban_registry::contract::ReadableAuthorities;

use super::advisory_feeds::{caller, instant, problem};
use super::affected::AFFECTED;
use super::findings_register::{Affordance, encoded};
use crate::application::port::{
    AdvisoryReference, FeedsNoLongerSynced, FindingsAccess, KnownAdvisories, KnownCursor,
    KnownFilter,
};
use crate::application::{KnownPage, known_advisories};
use crate::contract::{BaseScore, CurrentAdvisorySet};

pub const KNOWN_ADVISORIES: &str = "/api/advisories";
pub const KNOWN_ADVISORIES_TOTAL: &str = "/api/advisories/total";

/// The advisories a page holds.
const PAGE: usize = 50;

/// What the advisories kept are read from, and who is calling.
pub struct KnownAdvisoriesApi<A, U, K, V, F, S> {
    access: A,
    authorities: U,
    known: K,
    advisory_sets: V,
    feeds: F,
    sessions: S,
}

impl<A, U, K, V, F, S> KnownAdvisoriesApi<A, U, K, V, F, S> {
    pub fn new(
        access: A,
        authorities: U,
        known: K,
        advisory_sets: V,
        feeds: F,
        sessions: S,
    ) -> Self {
        Self {
            access,
            authorities,
            known,
            advisory_sets,
            feeds,
            sessions,
        }
    }
}

type Shared<A, U, K, V, F, S> = State<Arc<KnownAdvisoriesApi<A, U, K, V, F, S>>>;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct KnownPageQuery {
    /// The page to read, as a previous answer's `next` names it.
    after: Option<String>,
}

/// Which of the advisories kept are read; every one when none is named.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct KnownFilterQuery {
    /// Only the advisories this names in full: their id, a CVE they alias or come from, or a
    /// package they affect.
    named: Option<String>,
    /// Only the advisories this feed publishes, one of the page's `feeds`.
    feed: Option<String>,
}

impl KnownFilterQuery {
    fn filter(self) -> KnownFilter {
        KnownFilter {
            named: self
                .named
                .map(|named| named.trim().to_owned())
                .filter(|named| !named.is_empty()),
            feed: self.feed.filter(|feed| !feed.is_empty()),
        }
    }
}

/// A page of the advisories kept, and how to read the next.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct KnownAdvisoriesView {
    /// The last advisory set committed; 0 before the first.
    #[schema(example = 12)]
    advisory_set: i64,
    /// When the oldest feed's advisories are from; absent where no feed is synced.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-12-10T11:46:00Z")]
    refreshed_at: Option<String>,
    advisories: Vec<KnownAdvisoryView>,
    /// The feeds the advisories may be read by: those any is kept from.
    #[schema(example = json!(["Alpine", "Debian", "npm"]))]
    feeds: Vec<String>,
    /// How many advisories there are across every page, through the same filters.
    total: Affordance,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
}

/// How many advisories there are across every page.
#[derive(Debug, Serialize, ToSchema)]
pub struct KnownAdvisoriesTotalView {
    #[schema(example = 284_512)]
    advisories: u64,
}

/// An advisory a feed published, as kept.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct KnownAdvisoryView {
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    advisory: String,
    #[schema(example = "npm")]
    feed: String,
    /// False where the feed is no longer synced: the advisory still counts in verdicts, and nothing
    /// updates it.
    is_feed_synced: bool,
    /// The one CVE it is about; absent when its id says it, or when it names several or none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "CVE-2023-44270")]
    cve: Option<String>,
    /// In its feed's words: its summary, else how its details start; absent when it gives neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "PostCSS line return parsing error")]
    summary: Option<String>,
    /// As the feed states it; absent when it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "MODERATE")]
    severity: Option<String>,
    /// The highest CVSS base score it states; absent when it states none, or until it is scored.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 5.3)]
    score: Option<f64>,
    /// Whether it states a score; absent until the score is read.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_score_stated: Option<bool>,
    /// When its feed last modified it.
    #[schema(example = "2026-12-09T08:15:00Z")]
    modified_at: String,
    /// Its feed withdrew it: it affects nothing.
    is_withdrawn: bool,
    /// Its feed stopped listing it: it affects nothing until it is listed again.
    is_no_longer_listed: bool,
    /// The holdings the caller may read of an artefact it is found in.
    #[schema(example = 12)]
    affected_holdings: u64,
    links: KnownAdvisoryLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KnownAdvisoryLinks {
    /// What the advisory affects, artefact by artefact, among what the caller may read.
    affected: Affordance,
}

#[utoipa::path(
    get,
    path = KNOWN_ADVISORIES,
    operation_id = "read_known_advisories",
    tag = "advisories",
    params(KnownFilterQuery, KnownPageQuery),
    responses(
        (status = 200, description = "A page of the advisories kept, the last modified first", body = KnownAdvisoriesView),
        (status = 400, description = "A page that was not offered", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 503, description = "The advisories cannot be read for now", body = super::advisory_feeds::Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<A, U, K, V, F, S>(
    State(api): Shared<A, U, K, V, F, S>,
    Query(filter): Query<KnownFilterQuery>,
    Query(query): Query<KnownPageQuery>,
    headers: HeaderMap,
) -> Response
where
    A: FindingsAccess,
    U: ReadableAuthorities,
    K: KnownAdvisories,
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
    let page = known_advisories(
        &api.access,
        &api.authorities,
        &api.known,
        &api.advisory_sets,
        &api.feeds,
        &caller,
        &filter,
        after.as_ref(),
        PAGE,
    )
    .await;
    match page {
        Ok(page) => Json(view_of(page, &filter)).into_response(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

#[utoipa::path(
    get,
    path = KNOWN_ADVISORIES_TOTAL,
    operation_id = "read_known_advisories_total",
    tag = "advisories",
    params(KnownFilterQuery),
    responses(
        (status = 200, description = "How many advisories are kept, across every page", body = KnownAdvisoriesTotalView),
        (status = 401, description = "No session", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 503, description = "The advisories cannot be read for now", body = super::advisory_feeds::Problem, content_type = "application/problem+json")
    )
)]
pub async fn total<A, U, K, V, F, S>(
    State(api): Shared<A, U, K, V, F, S>,
    Query(filter): Query<KnownFilterQuery>,
    headers: HeaderMap,
) -> Response
where
    K: KnownAdvisories,
    S: Sessions,
{
    match caller(&api.sessions, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => return session_required(),
        Err(()) => return unavailable(),
    }
    match api.known.total(&filter.filter()).await {
        Ok(advisories) => Json(KnownAdvisoriesTotalView { advisories }).into_response(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

fn view_of(page: KnownPage, filter: &KnownFilter) -> KnownAdvisoriesView {
    KnownAdvisoriesView {
        advisory_set: page.advisory_set,
        refreshed_at: page.refreshed_at.map(instant),
        advisories: page
            .advisories
            .into_iter()
            .map(|known| KnownAdvisoryView {
                links: KnownAdvisoryLinks {
                    affected: offered(AFFECTED.replace("{id}", &known.advisory.id)),
                },
                is_feed_synced: !page.feeds_no_longer_synced.contains(&known.advisory.feed),
                cve: known
                    .cve
                    .filter(|cve| !known.advisory.id.ends_with(cve.as_str())),
                advisory: known.advisory.id,
                feed: known.advisory.feed,
                summary: known.summary,
                severity: known.severity,
                score: known.scoring.stated().map(BaseScore::value),
                is_score_stated: known.scoring.is_stated(),
                modified_at: instant(known.modified),
                is_withdrawn: known.is_withdrawn,
                is_no_longer_listed: known.is_no_longer_listed,
                affected_holdings: known.affected,
            })
            .collect(),
        feeds: page.feeds,
        total: offered(address(KNOWN_ADVISORIES_TOTAL, filter, None)),
        next: page
            .next
            .map(|after| offered(address(KNOWN_ADVISORIES, filter, Some(&after)))),
    }
}

fn offered(href: String) -> Affordance {
    Affordance {
        method: "GET",
        href,
    }
}

/// `path` with the same filters, reading after `after`.
fn address(path: &str, filter: &KnownFilter, after: Option<&KnownCursor>) -> String {
    let parameters: Vec<String> = [
        filter
            .named
            .as_deref()
            .map(|named| format!("named={}", encoded(named))),
        filter
            .feed
            .as_deref()
            .map(|feed| format!("feed={}", encoded(feed))),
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

fn cursor_of(after: &KnownCursor) -> String {
    let fields = [
        instant(after.modified),
        after.advisory.feed.clone(),
        after.advisory.id.clone(),
    ];
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).expect("strings serialise"))
}

/// The cursor a `next` named; none for anything this did not offer.
fn cursor_from(text: &str) -> Option<KnownCursor> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    let [modified, feed, id]: [String; 3] = serde_json::from_slice(&bytes).ok()?;
    Some(KnownCursor {
        modified: OffsetDateTime::parse(&modified, &Rfc3339).ok()?,
        advisory: AdvisoryReference { feed, id },
    })
}

fn session_required() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:session-required",
        "Sign in to read the advisories.",
    )
}

fn unknown_page() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "urn:vauban:problem:page-unknown",
        "This page of the advisories was not offered.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:advisories-unavailable",
        "The advisories cannot be read for now.",
    )
}

pub fn known_advisories_router<A, U, K, V, F, S>(
    api: KnownAdvisoriesApi<A, U, K, V, F, S>,
) -> Router
where
    A: FindingsAccess + 'static,
    U: ReadableAuthorities + 'static,
    K: KnownAdvisories + 'static,
    V: CurrentAdvisorySet + 'static,
    F: FeedsNoLongerSynced + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(KNOWN_ADVISORIES, get(read::<A, U, K, V, F, S>))
        .route(KNOWN_ADVISORIES_TOTAL, get(total::<A, U, K, V, F, S>))
        .with_state(Arc::new(api))
}
