//! `/api/artefacts`: what the caller may read, a page at a time; `/api/artefacts/{digest}`, one
//! artefact, where the caller may read it; and `/api/artefacts/resolve`, a tag resolved to the
//! digest it points at.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_intel_contract::UncomparedComponents;
use vauban_long_reads::stopped;
use vauban_policy_contract::{VerdictState, VerdictStates, verdicts_of, waivers_of};
use vauban_storage::contract::Digest;

use super::ecosystem::EcosystemView;
use super::repositories::{
    Affordance, ListRefusedProblem, Problem, caller, list_refused, problem, unavailable,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::OffsetDateTime;
use vauban_composition_contract::UndeterminedCompositions;
use vauban_ecosystem::contract::Ecosystem;

use crate::application::port::{ArtefactQuery, ListCursor, Referred};
use crate::application::port::{Placements, Repositories, RepositoryReading, SignedArtefacts};
use crate::application::{
    ArtefactsPage, JudgedPlacement, ListFacts, Narrowing, ReadablePlacements, ShownPlacement,
};
use crate::contract::ArtefactTags;
use crate::contract::{HeldPackage, Placement};
use crate::domain::Upstream;

pub const ARTEFACTS: &str = "/api/artefacts";
pub const RESOLVE: &str = "/api/artefacts/resolve";
pub const ARTEFACT: &str = "/api/artefacts/{digest}";

/// What the artefact routes answer from.
pub struct ArtefactsApi<P, R, A, V, C, G, N, S> {
    placements: ReadablePlacements<P, R, A>,
    /// What the list asks of each listed artefact: its verdict, whether its composition is
    /// undetermined, whether it carries a signature that verifies, and how many of its components
    /// were not compared with any advisory.
    facts: ListFacts<V, C, G, N>,
    /// Where the composition root says an artefact's composition is answered.
    composition_of: fn(&str) -> String,
    /// Where the composition root says an artefact's findings are answered.
    findings_of: fn(&str) -> String,
    /// Where the composition root says an artefact's provenance is answered.
    provenance_of: fn(&str) -> String,
    /// Where the composition root says an artefact's signatures are answered.
    signatures_of: fn(&str) -> String,
    sessions: S,
}

impl<P, R, A, V, C, G, N, S> ArtefactsApi<P, R, A, V, C, G, N, S> {
    pub fn new(
        placements: ReadablePlacements<P, R, A>,
        facts: ListFacts<V, C, G, N>,
        composition_of: fn(&str) -> String,
        findings_of: fn(&str) -> String,
        provenance_of: fn(&str) -> String,
        signatures_of: fn(&str) -> String,
        sessions: S,
    ) -> Self {
        Self {
            placements,
            facts,
            composition_of,
            findings_of,
            provenance_of,
            signatures_of,
            sessions,
        }
    }
}

type Shared<P, R, A, V, C, G, N, S> = State<Arc<ArtefactsApi<P, R, A, V, C, G, N, S>>>;

/// Where the artefact is held.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactPlacementView {
    #[schema(example = "released/app")]
    repository: String,
    /// The package version it is held as; absent for an image.
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<HeldPackageView>,
    tags: Vec<String>,
    /// Held by a repository declared immutable.
    is_released: bool,
    /// When it was pushed, or downloaded where a remote repository holds it.
    #[schema(example = "2026-12-01T09:00:00Z")]
    pushed_at: String,
    /// The upstream the repository downloads from, where it is a remote; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "https://registry-1.docker.io/library/nginx")]
    upstream: Option<String>,
    links: ArtefactPlacementLinks,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactPlacementLinks {
    /// The released repositories the caller may promote it into from here; absent for what no
    /// promotion moves.
    #[serde(skip_serializing_if = "Option::is_none")]
    promotion_targets: Option<Affordance>,
}

/// A package's version, as its ecosystem names it.
#[derive(Debug, Serialize, ToSchema)]
pub struct HeldPackageView {
    #[schema(example = "left-pad")]
    name: String,
    #[schema(example = "1.0.0")]
    version: String,
}

impl From<HeldPackage> for HeldPackageView {
    fn from(package: HeldPackage) -> Self {
        Self {
            name: package.name,
            version: package.version,
        }
    }
}

/// What may be read about the artefact; each other link is offered by the context that answers it,
/// and none of them for a Maven release that holds only its pom.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactLinks {
    #[serde(rename = "self")]
    own: Affordance,
    /// Its verdict in each repository the caller may read.
    #[serde(skip_serializing_if = "Option::is_none")]
    verdicts: Option<Affordance>,
    /// The waivers in force over its findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    waivers: Option<Affordance>,
    /// What it is made of.
    #[serde(skip_serializing_if = "Option::is_none")]
    composition: Option<Affordance>,
    /// The advisories that affect what it is made of.
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<Affordance>,
    /// The SLSA provenances attached to it, and whether they verify.
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Affordance>,
    /// The signatures attached to it, and whether each verifies.
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: Option<Affordance>,
    /// The images it lists, offered by a multi-arch image.
    #[serde(skip_serializing_if = "Option::is_none")]
    images: Option<Affordance>,
}

/// One artefact, as the caller may read it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    #[schema(example = "application/vnd.oci.image.manifest.v1+json")]
    media_type: String,
    /// Each repository the caller may read that holds it, by name.
    placements: Vec<ArtefactPlacementView>,
    links: ArtefactLinks,
}

impl ArtefactView {
    fn of(
        digest: &Digest,
        placements: Vec<ShownPlacement>,
        composition_of: fn(&str) -> String,
        findings_of: fn(&str) -> String,
        provenance_of: fn(&str) -> String,
        signatures_of: fn(&str) -> String,
    ) -> Self {
        let first = placements.first().map(|shown| &shown.placement);
        let is_index = first.is_some_and(Placement::is_index);
        let is_pom = first.is_some_and(Placement::is_pom);
        let judged_at = |address_of: fn(&str) -> String| {
            (!is_pom).then(|| Affordance {
                method: "GET",
                href: address_of(&digest.to_string()),
            })
        };
        Self {
            digest: digest.to_string(),
            media_type: first
                .map(|placement| placement.media_type.clone())
                .unwrap_or_default(),
            placements: placements
                .into_iter()
                .map(
                    |ShownPlacement {
                         placement,
                         upstream,
                     }| ArtefactPlacementView {
                        upstream: upstream.as_ref().map(Upstream::shown),
                        links: ArtefactPlacementLinks {
                            promotion_targets: placement.is_manifest().then(|| Affordance {
                                method: "GET",
                                href: format!(
                                    "{ARTEFACTS}/{digest}/promotion-targets?from={}",
                                    placement.repository
                                ),
                            }),
                        },
                        package: placement.package.map(HeldPackageView::from),
                        repository: placement.repository,
                        tags: placement.tags,
                        is_released: placement.is_released,
                        pushed_at: placement
                            .pushed_at
                            .format(&Rfc3339)
                            .expect("a recorded time is RFC 3339"),
                    },
                )
                .collect(),
            links: ArtefactLinks {
                own: Affordance {
                    method: "GET",
                    href: format!("{ARTEFACTS}/{digest}"),
                },
                verdicts: judged_at(verdicts_of),
                waivers: judged_at(waivers_of),
                composition: judged_at(composition_of),
                findings: judged_at(findings_of),
                provenance: judged_at(provenance_of),
                signatures: judged_at(signatures_of),
                images: is_index.then(|| Affordance {
                    method: "GET",
                    href: format!("{ARTEFACTS}/{digest}/images"),
                }),
            },
        }
    }
}

/// What narrows the list, each left out to admit everything, and the page to read.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Part of a repository's name, a tag, a digest, a package's `name@version` or a Maven
    /// release's `group:artifact:version`, in any case.
    q: Option<String>,
    /// A repository's whole name.
    repository: Option<String>,
    /// `oci`, `npm` or `maven`.
    ecosystem: Option<String>,
    /// `compliant`, `non-compliant`, `unevaluable`, `pending` for one not judged under the inputs
    /// as they are now, `judged-by-image` for an index, or `attached` for signatures or attestations
    /// served beside their image. A list narrowed so reads a bounded number of placements per
    /// request: a page may hold fewer rows than a full one, or none, and still name a `next`.
    verdict: Option<String>,
    /// `undetermined`, for the artefacts whose composition is recorded partial or unknown;
    /// bounded per request as `verdict` is.
    composition: Option<String>,
    /// `true`, for the artefacts with at least one signature that verifies, whoever signed it:
    /// keyless, or with a key the trust of the repository holding it declares. Bounded per request
    /// as `verdict` is.
    signed: Option<String>,
    /// The page to read, as a previous answer's `next` names it.
    after: Option<String>,
}

/// An artefact held in one repository the caller may read.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListedArtefactView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    #[schema(example = "released/app")]
    repository: String,
    ecosystem: EcosystemView,
    #[schema(example = "application/vnd.oci.image.manifest.v1+json")]
    media_type: String,
    /// The package version it is held as; absent for an image.
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<HeldPackageView>,
    tags: Vec<String>,
    /// Held by a repository declared immutable.
    is_released: bool,
    #[schema(example = "2026-12-01T09:00:00Z")]
    pushed_at: String,
    /// `compliant`, `non-compliant`, `unevaluable`, `pending`: not judged under the inputs as they
    /// are now, `judged-by-image`: an index, each image it lists being judged on its own,
    /// `attached`: signatures or attestations served beside their image, not judged, or
    /// `nothing-to-judge`: a Maven release that holds only its pom. None of the last four is
    /// compliant.
    #[schema(example = "pending")]
    verdict: &'static str,
    /// How many of its components were not compared with any advisory. Absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 3)]
    uncompared: Option<u64>,
    /// What it refers to, where it is a referrer judged on its own; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    referred: Option<ReferredView>,
    links: ListedArtefactLinks,
}

/// The image a listed referrer is about, and the type of artefact it says it is.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReferredView {
    subject: ReferredSubjectView,
    /// Its `artifactType`; absent where it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "application/vnd.example.release-notes")]
    artifact_type: Option<String>,
}

/// What a listed referrer is about: its digest, its tags in the referrer's repository, and, where
/// that repository holds it, the way to its page.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReferredSubjectView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    links: Option<ListedArtefactLinks>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListedArtefactLinks {
    #[serde(rename = "self")]
    own: Affordance,
}

/// A page of the artefacts the caller may read, newest push first, and how to read the next:
/// a page narrowed by verdict may hold fewer rows than a full one while `next` names more.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactsView {
    artefacts: Vec<ListedArtefactView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
    /// How many artefacts a page narrowed by verdict passed over as not judged yet; reading pages
    /// asks for their verdicts, some at each read. Absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 3)]
    pending_left_out: Option<usize>,
}

impl ReferredView {
    fn of(referred: Referred) -> Self {
        let digest = referred.subject.to_string();
        let links = referred.is_subject_held.then(|| ListedArtefactLinks {
            own: Affordance {
                method: "GET",
                href: format!("{ARTEFACTS}/{digest}"),
            },
        });
        Self {
            subject: ReferredSubjectView {
                digest,
                tags: referred.subject_tags,
                links,
            },
            artifact_type: referred.artifact_type,
        }
    }
}

impl ListedArtefactView {
    fn of(judged: JudgedPlacement) -> Self {
        let listed = judged.listed;
        let digest = listed.digest.to_string();
        Self {
            links: ListedArtefactLinks {
                own: Affordance {
                    method: "GET",
                    href: format!("{ARTEFACTS}/{digest}"),
                },
            },
            digest,
            repository: listed.placement.repository,
            ecosystem: listed.ecosystem.into(),
            media_type: listed.placement.media_type,
            package: listed.placement.package.map(HeldPackageView::from),
            tags: listed.placement.tags,
            is_released: listed.placement.is_released,
            verdict: verdict_text(judged.verdict),
            uncompared: (judged.uncompared > 0).then_some(judged.uncompared),
            referred: listed.referred.map(ReferredView::of),
            pushed_at: listed
                .placement
                .pushed_at
                .format(&Rfc3339)
                .expect("a recorded time is RFC 3339"),
        }
    }
}

fn ecosystem_from(text: &str) -> Option<Ecosystem> {
    text.parse().ok()
}

fn artefacts_view(query: &ListQuery, page: ArtefactsPage) -> ArtefactsView {
    ArtefactsView {
        artefacts: page
            .placements
            .into_iter()
            .map(ListedArtefactView::of)
            .collect(),
        next: page.next.map(|after| Affordance {
            method: "GET",
            href: next_page(query, &after),
        }),
        pending_left_out: (page.pending_left_out > 0).then_some(page.pending_left_out),
    }
}

/// The list's address with the same filters, reading after `after`.
fn next_page(query: &ListQuery, after: &ListCursor) -> String {
    let filters = [
        ("q", query.q.as_deref()),
        ("repository", query.repository.as_deref()),
        ("ecosystem", query.ecosystem.as_deref()),
        ("verdict", query.verdict.as_deref()),
        ("composition", query.composition.as_deref()),
        ("signed", query.signed.as_deref()),
    ];
    let mut parameters: Vec<String> = filters
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}={}", encoded(value))))
        .collect();
    parameters.push(format!("after={}", cursor_of(after)));
    format!("{ARTEFACTS}?{}", parameters.join("&"))
}

fn cursor_of(after: &ListCursor) -> String {
    let fields = [
        after.pushed_at.unix_timestamp_nanos().to_string(),
        after.repository.clone(),
        after.digest.clone(),
    ];
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).expect("strings serialise"))
}

/// The cursor a `next` named; none for anything this did not offer.
fn cursor_from(text: &str) -> Option<ListCursor> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    let [nanos, repository, digest]: [String; 3] = serde_json::from_slice(&bytes).ok()?;
    let pushed_at = OffsetDateTime::from_unix_timestamp_nanos(nanos.parse().ok()?).ok()?;
    Some(ListCursor {
        pushed_at,
        repository,
        digest,
    })
}

/// Percent-encodes all but the characters a query value may carry bare.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b'/' | b':' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// The query and page a list request names; none when a criterion names nothing known.
/// Why a list was refused: filters it does not have, by name, or a page it did not offer.
enum ListRefusal {
    Filters(Vec<&'static str>),
    Page,
}

fn list_query(
    query: &ListQuery,
) -> Result<(ArtefactQuery, Narrowing, Option<ListCursor>), ListRefusal> {
    let ecosystem = known(query.ecosystem.as_deref(), ecosystem_from);
    let verdict = known(query.verdict.as_deref(), verdict_from);
    let composition = known(query.composition.as_deref(), |text| {
        (text == "undetermined").then_some(())
    });
    let signed = known(query.signed.as_deref(), |text| {
        (text == "true").then_some(())
    });
    let refused: Vec<&'static str> = [
        ("ecosystem", ecosystem.is_none()),
        ("verdict", verdict.is_none()),
        ("composition", composition.is_none()),
        ("signed", signed.is_none()),
    ]
    .into_iter()
    .filter_map(|(name, is_refused)| is_refused.then_some(name))
    .collect();
    let (Some(ecosystem), Some(verdict), Some(composition), Some(signed)) =
        (ecosystem, verdict, composition, signed)
    else {
        return Err(ListRefusal::Filters(refused));
    };
    let after = match query.after.as_deref() {
        None => None,
        Some(text) => Some(cursor_from(text).ok_or(ListRefusal::Page)?),
    };
    Ok((
        ArtefactQuery {
            text: query.q.clone().filter(|text| !text.is_empty()),
            repository: query.repository.clone(),
            ecosystem,
        },
        Narrowing {
            verdict,
            is_composition_undetermined: composition.is_some(),
            is_signed: signed.is_some(),
        },
        after,
    ))
}

/// A criterion left out admits everything; one given must name something known.
fn known<T>(text: Option<&str>, parse: impl Fn(&str) -> Option<T>) -> Option<Option<T>> {
    match text {
        None => Some(None),
        Some(text) => parse(text).map(Some),
    }
}

fn verdict_text(verdict: Option<VerdictState>) -> &'static str {
    let Some(verdict) = verdict else {
        return "nothing-to-judge";
    };
    match verdict {
        VerdictState::Compliant => "compliant",
        VerdictState::NonCompliant => "non-compliant",
        VerdictState::Unevaluable | VerdictState::GivenUp => "unevaluable",
        VerdictState::Pending => "pending",
        VerdictState::JudgedByImage => "judged-by-image",
        VerdictState::Attached => "attached",
    }
}

fn verdict_from(text: &str) -> Option<VerdictState> {
    match text {
        "compliant" => Some(VerdictState::Compliant),
        "non-compliant" => Some(VerdictState::NonCompliant),
        "unevaluable" => Some(VerdictState::Unevaluable),
        "pending" => Some(VerdictState::Pending),
        "judged-by-image" => Some(VerdictState::JudgedByImage),
        "attached" => Some(VerdictState::Attached),
        _ => None,
    }
}

#[utoipa::path(
    get,
    path = ARTEFACTS,
    operation_id = "list_artefacts",
    tag = "artefacts",
    params(ListQuery),
    responses(
        (status = 200, description = "A page of the artefacts the caller may read, newest push first; narrowed by verdict, a page may hold fewer rows than a full one, or none, and still name a next", body = ArtefactsView),
        (status = 400, description = "A filter not known, each named, or a page this did not offer", body = ListRefusedProblem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Artefacts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list<P, R, A, V, C, G, N, S>(
    State(api): Shared<P, R, A, V, C, G, N, S>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    V: VerdictStates,
    C: UndeterminedCompositions,
    G: SignedArtefacts,
    N: UncomparedComponents,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let (filter, wanted, after) = match list_query(&query) {
        Ok(asked) => asked,
        Err(refusal) => {
            let filters = match refusal {
                ListRefusal::Filters(refused) => Some(refused),
                ListRefusal::Page => None,
            };
            return list_refused(
                "urn:vauban:problem:artefacts-query-invalid",
                "Name a known ecosystem, verdict and composition, `signed=true` alone, and follow a next page as an answer named it.",
                filters,
            );
        }
    };
    let page = api
        .placements
        .list(&caller, &filter, wanted, after.as_ref(), &api.facts)
        .await;
    match page {
        Ok(page) => Json(artefacts_view(&query, page)).into_response(),
        Err(error) => {
            tracing::error!(%error, "the artefacts could not be listed");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

/// A tag to resolve to the digest it points at.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TagQuery {
    /// The repository's name, slashes and all.
    repository: String,
    tag: String,
}

/// One answer for an artefact never held and one the caller may read nowhere.
pub(super) fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

#[utoipa::path(
    get,
    path = "/api/artefacts/{digest}",
    operation_id = "read_artefact",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The artefact, where the caller may read it", body = ArtefactView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Artefacts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, R, A, V, C, G, N, S>(
    State(api): Shared<P, R, A, V, C, G, N, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match api.placements.shown(&caller, &digest).await {
        Ok(placements) if placements.is_empty() => unknown(),
        Ok(placements) => Json(ArtefactView::of(
            &digest,
            placements,
            api.composition_of,
            api.findings_of,
            api.provenance_of,
            api.signatures_of,
        ))
        .into_response(),
        Err(error) => {
            tracing::error!(%error, "an artefact could not be read");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

#[utoipa::path(
    get,
    path = RESOLVE,
    operation_id = "resolve_tag",
    tag = "artefacts",
    params(TagQuery),
    responses(
        (status = 303, description = "The artefact the tag points at, at its digest's address"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No tag the caller may read is known under this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Artefacts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn resolve<P, R, A, V, C, G, N, S>(
    State(api): Shared<P, R, A, V, C, G, N, S>,
    Query(query): Query<TagQuery>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    match api
        .placements
        .tagged(&caller, &query.repository, &query.tag)
        .await
    {
        Ok(Some(digest)) => (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, format!("{ARTEFACTS}/{digest}"))],
        )
            .into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a tag could not be resolved");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

pub fn artefacts_router<P, R, A, V, C, G, N, S>(api: ArtefactsApi<P, R, A, V, C, G, N, S>) -> Router
where
    P: Placements + 'static,
    R: Repositories + 'static,
    A: RepositoryReading + 'static,
    V: VerdictStates + 'static,
    C: UndeterminedCompositions + 'static,
    G: SignedArtefacts + 'static,
    N: UncomparedComponents + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACTS, get(list::<P, R, A, V, C, G, N, S>))
        .route(RESOLVE, get(resolve::<P, R, A, V, C, G, N, S>))
        .route(ARTEFACT, get(read::<P, R, A, V, C, G, N, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(list, read, resolve, super::indexed_images::read),
    tags((name = "artefacts", description = "One artefact by its digest, where the caller may read it."))
)]
struct ArtefactsDocument;

/// The artefact routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    ArtefactsDocument::openapi()
}
