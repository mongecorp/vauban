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
use vauban_policy_contract::WaiversInForce;
use vauban_registry::contract::{ArtefactHoldings, ReadableAuthorities};

use super::advisory_feeds::{caller, instant, problem};
use super::affected::AFFECTED;
use crate::application::port::{FindingsAccess, FindingsRegister, RegisterCursor};
use crate::application::{RegisterPage, findings_register};
use crate::contract::CurrentAdvisorySet;

pub const FINDINGS_REGISTER: &str = "/api/findings";

/// What the register is read from, and who is calling.
pub struct FindingsRegisterApi<A, U, R, H, W, V, S> {
    access: A,
    authorities: U,
    register: R,
    holdings: H,
    waivers: W,
    advisory_sets: V,
    sessions: S,
}

impl<A, U, R, H, W, V, S> FindingsRegisterApi<A, U, R, H, W, V, S> {
    pub fn new(
        access: A,
        authorities: U,
        register: R,
        holdings: H,
        waivers: W,
        advisory_sets: V,
        sessions: S,
    ) -> Self {
        Self {
            access,
            authorities,
            register,
            holdings,
            waivers,
            advisory_sets,
            sessions,
        }
    }
}

type Shared<A, U, R, H, W, V, S> = State<Arc<FindingsRegisterApi<A, U, R, H, W, V, S>>>;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RegisterQuery {
    /// The page to read, as a previous answer's `next` names it.
    after: Option<String>,
}

/// A page of the register, and how to read the next.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingsRegisterView {
    /// The advisory set the findings were matched against.
    #[schema(example = 12)]
    advisory_set: i64,
    /// When the least recently refreshed feed was last refreshed; absent before the first sync.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-12-10T11:46:00Z")]
    refreshed_at: Option<String>,
    advisories: Vec<RegisteredAdvisoryView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
}

/// An advisory found in at least one artefact.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredAdvisoryView {
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    advisory: String,
    #[schema(example = "GHSA")]
    feed: String,
    /// As the feed states it; absent when it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "HIGH")]
    severity: Option<String>,
    /// A version that fixes it is published.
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
    links: RegisteredAdvisoryLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisteredAdvisoryLinks {
    /// What the advisory affects across the install, artefact by artefact: offered to whoever
    /// administers it.
    #[serde(skip_serializing_if = "Option::is_none")]
    affected: Option<Affordance>,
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
    params(RegisterQuery),
    responses(
        (status = 200, description = "A page of the advisories reaching a holding the caller may read, most released first", body = FindingsRegisterView),
        (status = 400, description = "A page that was not offered", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = super::advisory_feeds::Problem, content_type = "application/problem+json"),
        (status = 503, description = "The register cannot be read for now", body = super::advisory_feeds::Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<A, U, R, H, W, V, S>(
    State(api): Shared<A, U, R, H, W, V, S>,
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
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to read the findings.",
            );
        }
        Err(()) => return unavailable(),
    };
    let after = match query.after.as_deref().map(cursor_from) {
        None => None,
        Some(Some(after)) => Some(after),
        Some(None) => return unknown_page(),
    };
    let page = findings_register(
        &api.access,
        &api.authorities,
        &api.register,
        &api.holdings,
        &api.waivers,
        &api.advisory_sets,
        &caller,
        after.as_ref(),
        PAGE,
        OffsetDateTime::now_utc(),
    )
    .await;
    match page {
        Ok(page) => Json(view_of(page)).into_response(),
        Err(_) => unavailable(),
    }
}

/// The advisories a page holds.
const PAGE: usize = 50;

fn view_of(page: RegisterPage) -> FindingsRegisterView {
    let is_install_wide = page.is_install_wide;
    FindingsRegisterView {
        advisory_set: page.advisory_set,
        refreshed_at: page.refreshed_at.map(instant),
        advisories: page
            .advisories
            .into_iter()
            .map(|registered| RegisteredAdvisoryView {
                links: RegisteredAdvisoryLinks {
                    affected: is_install_wide.then(|| Affordance {
                        method: "GET",
                        href: AFFECTED.replace("{id}", &registered.found.advisory),
                    }),
                },
                advisory: registered.found.advisory,
                feed: registered.found.feed,
                severity: registered.found.severity,
                is_fix_available: registered.found.is_fix_available,
                affected_holdings: registered.found.affected,
                released: registered.found.released,
                waived: registered.waived,
            })
            .collect(),
        next: page.next.map(|after| Affordance {
            method: "GET",
            href: format!("{FINDINGS_REGISTER}?after={}", cursor_of(&after)),
        }),
    }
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

pub fn findings_register_router<A, U, R, H, W, V, S>(
    api: FindingsRegisterApi<A, U, R, H, W, V, S>,
) -> Router
where
    A: FindingsAccess + 'static,
    U: ReadableAuthorities + 'static,
    R: FindingsRegister + 'static,
    H: ArtefactHoldings + 'static,
    W: WaiversInForce + 'static,
    V: CurrentAdvisorySet + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(FINDINGS_REGISTER, get(read::<A, U, R, H, W, V, S>))
        .with_state(Arc::new(api))
}
