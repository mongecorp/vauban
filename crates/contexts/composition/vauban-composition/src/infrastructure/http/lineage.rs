//! `/api/lineage`: which artefacts contain a component, at which paths, released or quarantined,
//! as far as the caller may read (VFR-10).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::{Caller, Sessions};
use vauban_registry::contract::ArtefactHoldings;

use super::LineageApi;
use crate::application::port::RepositoryReading;
use crate::application::{self, HeldPlacement, LineageLookupError, LineagePage};
use crate::contract::{Lineage, Placement};

pub const PATH: &str = "/api/lineage";

type Shared<L, H, R, S> = State<Arc<LineageApi<L, H, R, S>>>;

#[derive(Deserialize, IntoParams)]
pub struct LineageQuery {
    /// A package url: with a version, that component; without one, every version of its package.
    #[param(example = "pkg:npm/rxjs@7.8.1")]
    pub purl: String,
    /// The page to answer, as a previous answer's `next` names it.
    pub after: Option<String>,
}

/// A page of the artefacts that contain a component, and how to read the next.
#[derive(Serialize, ToSchema)]
pub struct LineageView {
    pub placements: Vec<PlacementView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Affordance>,
}

/// Where in an artefact the component sits; one per path, never merged.
#[derive(Serialize, ToSchema)]
pub struct PlacementView {
    #[schema(example = "sha256:8f2a91…")]
    pub artefact: String,
    #[schema(example = "pkg:npm/rxjs@7.8.1")]
    pub component: String,
    #[schema(example = "app/node_modules/rxjs/package.json")]
    pub path: String,
    /// The repositories holding the artefact that the caller may read.
    pub repositories: Vec<HoldingView>,
}

#[derive(Serialize, ToSchema)]
pub struct HoldingView {
    #[schema(example = "releases/api")]
    pub name: String,
    pub state: ReleaseState,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseState {
    Released,
    Quarantined,
}

/// A transition the server offers: the request that takes it.
#[derive(Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "GET")]
    pub method: &'static str,
    #[schema(example = "/api/lineage?purl=pkg%3Anpm%2Frxjs&after=WyJw…")]
    pub href: String,
}

/// What went wrong, as RFC 9457 describes it.
#[derive(Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:not-a-purl")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

impl Problem {
    fn new(status: StatusCode, kind: &str, detail: &'static str) -> Self {
        Self {
            kind: format!("urn:vauban:problem:{kind}"),
            detail,
            status: status.as_u16(),
        }
    }

    fn session_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "session-required",
            "Sign in to continue.",
        )
    }

    fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lineage-unavailable",
            "The lineage is unavailable for now.",
        )
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).expect("a problem carries a valid status");
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(self),
        )
            .into_response()
    }
}

/// Which artefacts contain a component, or any version of a package.
#[utoipa::path(
    get,
    path = PATH,
    tag = "lineage",
    params(LineageQuery),
    responses(
        (status = 200, description = "A page of the placements the caller may read", body = LineageView),
        (status = 400, description = "Not a package url, or not a page this answered", body = Problem,
         content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn lookup<L: Lineage, H: ArtefactHoldings, R: RepositoryReading, S: Sessions>(
    State(api): Shared<L, H, R, S>,
    headers: HeaderMap,
    Query(query): Query<LineageQuery>,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let after = match query.after.as_deref().map(placement_of).transpose() {
        Ok(after) => after,
        Err(problem) => return problem.into_response(),
    };
    let page = application::lineage_page(
        &api.lineage,
        &api.holdings,
        &api.reading,
        &caller,
        &query.purl,
        after.as_ref(),
    )
    .await;
    match page {
        Ok(page) => Json(view(&query.purl, page)).into_response(),
        Err(LineageLookupError::NotAPurl(_)) => Problem::new(
            StatusCode::BAD_REQUEST,
            "not-a-purl",
            "Name the component by its package url, such as pkg:npm/rxjs@7.8.1.",
        )
        .into_response(),
        Err(LineageLookupError::Unavailable(_)) => Problem::unavailable().into_response(),
    }
}

async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Caller, Problem> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Err(Problem::session_required());
    };
    match sessions.caller(cookies).await {
        Ok(Some(caller)) => Ok(caller),
        Ok(None) => Err(Problem::session_required()),
        Err(_) => Err(Problem::unavailable()),
    }
}

fn view(purl: &str, page: LineagePage) -> LineageView {
    LineageView {
        placements: page.placements.into_iter().map(placement_view).collect(),
        next: page.next.map(|after| Affordance {
            method: "GET",
            href: format!("{PATH}?purl={}&after={}", encoded(purl), cursor_of(&after)),
        }),
    }
}

fn placement_view(held: HeldPlacement) -> PlacementView {
    PlacementView {
        artefact: held.placement.artefact,
        component: held.placement.component,
        path: held.placement.path,
        repositories: held
            .holdings
            .into_iter()
            .map(|holding| HoldingView {
                name: holding.repository,
                state: match holding.is_released {
                    true => ReleaseState::Released,
                    false => ReleaseState::Quarantined,
                },
            })
            .collect(),
    }
}

fn cursor_of(after: &Placement) -> String {
    let fields = [&after.component, &after.artefact, &after.path];
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).expect("strings serialise"))
}

fn placement_of(cursor: &str) -> Result<Placement, Problem> {
    let not_a_page = || {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "not-a-page",
            "Follow the next page as an answer named it.",
        )
    };
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| not_a_page())?;
    let [component, artefact, path]: [String; 3] =
        serde_json::from_slice(&bytes).map_err(|_| not_a_page())?;
    Ok(Placement {
        artefact,
        component,
        path,
    })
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
