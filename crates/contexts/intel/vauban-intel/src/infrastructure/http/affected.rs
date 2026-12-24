//! `/api/advisories/{id}/affected`: what an advisory affects across every held artefact —
//! affected, undetermined, unaffected — for whoever administers the install, or over the artefacts a
//! reader may read.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;
use vauban_long_reads::stopped;
use vauban_registry::contract::Placement;

use super::advisory_feeds::{Problem, caller, problem};
use crate::application::port::{AdvisoryReference, ResolvedAdvisory};
use crate::application::{
    AffectedAnswer, AffectedArtefact, AffectedGroup, CauseCount, FindAffected, PageCursor, Pages,
    UndeterminedArtefact, UndeterminedCause, UndeterminedGroup,
};

pub const AFFECTED: &str = "/api/advisories/{id}/affected";

pub struct AffectedApi<Q, S> {
    question: Q,
    sessions: S,
}

impl<Q, S> AffectedApi<Q, S> {
    pub fn new(question: Q, sessions: S) -> Self {
        Self { question, sessions }
    }
}

/// The groups are counted by reads moments apart, so they may for a moment not add up to every
/// held artefact.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AffectedView {
    /// The records the id names, in each feed that keeps one; none for an id no feed knows. Every
    /// one found in what the caller may read, then others up to ten.
    advisories: Vec<ResolvedAdvisoryView>,
    /// How many more it names, none found in what the caller may read.
    #[schema(example = 0)]
    more_advisories: u64,
    affected: AffectedGroupView,
    undetermined: UndeterminedGroupView,
    unaffected: UnaffectedView,
    /// How many of the undetermined were judged on the SBOM their publisher signed, which is not
    /// searched here; absent when none was.
    #[serde(rename = "judgedOnSupplied", skip_serializing_if = "is_none_judged")]
    judged_on_supplied: u64,
}

fn is_none_judged(count: &u64) -> bool {
    *count == 0
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedAdvisoryView {
    #[schema(example = "GHSA")]
    feed: String,
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    id: String,
    is_withdrawn: bool,
    /// Its feed no longer lists it: it is matched by no range until the feed lists it again.
    is_no_longer_listed: bool,
}

/// The held artefacts the advisory is found in: how many, and a page of them, released first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedGroupView {
    count: u64,
    artefacts: Vec<AffectedArtefactView>,
    links: PageLinks,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AffectedArtefactView {
    #[schema(example = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    digest: String,
    /// Each place that holds it, by repository.
    placements: Vec<AffectedPlacementView>,
    /// Held by a repository declared immutable.
    is_released: bool,
    /// The records found in it.
    advisories: Vec<AdvisoryView>,
}

/// One repository holding the artefact, and what it is known as there.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AffectedPlacementView {
    #[schema(example = "released/app")]
    repository: String,
    #[schema(example = "application/vnd.oci.image.manifest.v1+json")]
    media_type: String,
    /// The package version it is held as; absent for an image.
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<AffectedPackageView>,
    tags: Vec<String>,
}

/// A package's version, as its ecosystem names it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AffectedPackageView {
    #[schema(example = "left-pad")]
    name: String,
    #[schema(example = "1.0.0")]
    version: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdvisoryView {
    #[schema(example = "GHSA")]
    feed: String,
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    id: String,
}

/// The held artefacts neither found affected nor of a complete composition: how many, how many
/// for each cause, and a page of those of partial or unknown composition, released first. Those
/// not yet analysed are counted, never listed.
#[derive(Debug, Serialize, ToSchema)]
pub struct UndeterminedGroupView {
    count: u64,
    causes: Vec<CauseCountView>,
    artefacts: Vec<UndeterminedArtefactView>,
    links: PageLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CauseCountView {
    #[schema(example = "not-analysed")]
    cause: &'static str,
    count: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UndeterminedArtefactView {
    #[schema(example = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    digest: String,
    placements: Vec<AffectedPlacementView>,
    is_released: bool,
    #[schema(example = "partial-composition")]
    cause: &'static str,
}

/// How many held artefacts are of complete composition and not found affected.
#[derive(Debug, Serialize, ToSchema)]
pub struct UnaffectedView {
    count: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PageLinks {
    /// The next page, when more artefacts follow.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedQuery {
    affected_after: Option<String>,
    undetermined_after: Option<String>,
}

impl From<ResolvedAdvisory> for ResolvedAdvisoryView {
    fn from(resolved: ResolvedAdvisory) -> Self {
        Self {
            feed: resolved.advisory.feed,
            id: resolved.advisory.id,
            is_withdrawn: resolved.is_withdrawn,
            is_no_longer_listed: resolved.is_no_longer_listed,
        }
    }
}

impl From<AdvisoryReference> for AdvisoryView {
    fn from(advisory: AdvisoryReference) -> Self {
        Self {
            feed: advisory.feed,
            id: advisory.id,
        }
    }
}

impl From<&Placement> for AffectedPlacementView {
    fn from(placement: &Placement) -> Self {
        Self {
            repository: placement.repository.clone(),
            media_type: placement.media_type.clone(),
            package: placement
                .package
                .as_ref()
                .map(|package| AffectedPackageView {
                    name: package.name.clone(),
                    version: package.version.clone(),
                }),
            tags: placement.tags.clone(),
        }
    }
}

/// Where each artefact listed is held, by digest.
type Placements = HashMap<String, Vec<Placement>>;

fn placed(digest: &str, placements: &Placements) -> Vec<AffectedPlacementView> {
    let held = placements.get(digest).into_iter().flatten();
    held.map(Into::into).collect()
}

impl AffectedArtefactView {
    fn of(artefact: AffectedArtefact, placements: &Placements) -> Self {
        Self {
            placements: placed(&artefact.digest, placements),
            digest: artefact.digest,
            is_released: artefact.is_released,
            advisories: artefact.advisories.into_iter().map(Into::into).collect(),
        }
    }
}

impl UndeterminedArtefactView {
    fn of(artefact: UndeterminedArtefact, placements: &Placements) -> Self {
        Self {
            placements: placed(&artefact.digest, placements),
            digest: artefact.digest,
            is_released: artefact.is_released,
            cause: cause_name(artefact.cause),
        }
    }
}

impl From<CauseCount> for CauseCountView {
    fn from(counted: CauseCount) -> Self {
        Self {
            cause: cause_name(counted.cause),
            count: counted.count,
        }
    }
}

fn cause_name(cause: UndeterminedCause) -> &'static str {
    match cause {
        UndeterminedCause::NotAnalysed => "not-analysed",
        UndeterminedCause::PartialComposition => "partial-composition",
        UndeterminedCause::NoPackageDatabase => "no-package-database",
        UndeterminedCause::UnreadableDatabase => "unreadable-database",
        UndeterminedCause::UnsupportedDatabase => "unsupported-database",
        UndeterminedCause::LimitCrossed => "limit-crossed",
        UndeterminedCause::EscapesRoot => "escapes-root",
        UndeterminedCause::UnreadableLayer => "unreadable-layer",
        UndeterminedCause::UnreadableManifest => "unreadable-manifest",
    }
}

/// `released:` or `held:`, then the digest of the last artefact listed.
fn cursor_text(cursor: &PageCursor) -> String {
    let standing = if cursor.is_released {
        "released"
    } else {
        "held"
    };
    format!("{standing}:{}", cursor.digest)
}

fn cursor_of(text: &str) -> Option<PageCursor> {
    let (standing, digest) = text.split_once(':')?;
    let is_released = match standing {
        "released" => true,
        "held" => false,
        _ => return None,
    };
    digest.starts_with("sha256:").then(|| PageCursor {
        is_released,
        digest: digest.to_owned(),
    })
}

/// None when the query names a cursor this list never offered; Some(None) when it names none.
fn cursor_named(text: Option<&str>) -> Option<Option<PageCursor>> {
    match text {
        None => Some(None),
        Some(text) => cursor_of(text).map(Some),
    }
}

fn pages_of(query: &AffectedQuery) -> Option<Pages> {
    Some(Pages {
        affected_after: cursor_named(query.affected_after.as_deref())?,
        undetermined_after: cursor_named(query.undetermined_after.as_deref())?,
    })
}

fn next_link(id: &str, list: &str, next: Option<PageCursor>) -> PageLinks {
    PageLinks {
        next: next.map(|cursor| Affordance {
            method: "GET",
            href: format!(
                "{}?{list}={}",
                AFFECTED.replace("{id}", id),
                cursor_text(&cursor)
            ),
        }),
    }
}

fn nothing_known() -> AffectedAnswer {
    AffectedAnswer {
        advisories: Vec::new(),
        more_advisories: 0,
        affected: AffectedGroup {
            count: 0,
            artefacts: Vec::new(),
            next: None,
        },
        undetermined: UndeterminedGroup {
            count: 0,
            causes: Vec::new(),
            artefacts: Vec::new(),
            next: None,
        },
        unaffected: 0,
        judged_on_supplied: 0,
        placements: HashMap::new(),
    }
}

fn view_of(id: &str, answer: AffectedAnswer) -> AffectedView {
    let placements = &answer.placements;
    AffectedView {
        advisories: answer.advisories.into_iter().map(Into::into).collect(),
        more_advisories: answer.more_advisories,
        affected: AffectedGroupView {
            count: answer.affected.count,
            artefacts: answer
                .affected
                .artefacts
                .into_iter()
                .map(|artefact| AffectedArtefactView::of(artefact, placements))
                .collect(),
            links: next_link(id, "affectedAfter", answer.affected.next),
        },
        undetermined: UndeterminedGroupView {
            count: answer.undetermined.count,
            causes: answer
                .undetermined
                .causes
                .into_iter()
                .map(Into::into)
                .collect(),
            artefacts: answer
                .undetermined
                .artefacts
                .into_iter()
                .map(|artefact| UndeterminedArtefactView::of(artefact, placements))
                .collect(),
            links: next_link(id, "undeterminedAfter", answer.undetermined.next),
        },
        unaffected: UnaffectedView {
            count: answer.unaffected,
        },
        judged_on_supplied: answer.judged_on_supplied,
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:affected-unavailable",
        "What the advisory affects cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = AFFECTED,
    operation_id = "read_affected",
    tag = "advisories",
    params(
        ("id" = String, Path, description = "A CVE, a GHSA or a feed's own advisory id"),
        ("affectedAfter" = Option<String>, Query, description = "Where the previous page of affected artefacts ended, as its `next` link names it"),
        ("undeterminedAfter" = Option<String>, Query, description = "Where the previous page of undetermined artefacts ended, as its `next` link names it")
    ),
    responses(
        (status = 200, description = "What the advisory affects, in three groups", body = AffectedView),
        (status = 400, description = "The page asked after is not one a `next` link names", body = Problem,
         content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "What the advisory affects cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<Q: FindAffected, S: Sessions>(
    State(api): State<Arc<AffectedApi<Q, S>>>,
    Path(id): Path<String>,
    Query(query): Query<AffectedQuery>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to ask what an advisory affects.",
            );
        }
        Err(()) => return unavailable(),
    };
    let Some(pages) = pages_of(&query) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "urn:vauban:problem:cursor-malformed",
            "The page asked after is not one this list offered.",
        );
    };
    match api.question.answer(&caller, &id, pages).await {
        Ok(answer) => Json(view_of(&id, answer.unwrap_or_else(nothing_known))).into_response(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

pub fn affected_router<Q, S>(api: AffectedApi<Q, S>) -> Router
where
    Q: FindAffected + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(AFFECTED, get(read::<Q, S>))
        .with_state(Arc::new(api))
}
