//! `/api/artefacts/{digest}/verdicts`: the artefact's verdict in each repository the caller may
//! read, as a pull there would meet it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_intel::contract::{ComparedComponents, Comparison};
use vauban_long_reads::stopped;
use vauban_policy_contract::PullDecision;
use vauban_provenance::contract::SignatureStanding;
use vauban_registry::contract::{ArtefactPlacements, PROMOTION_TARGETS, PromotionTargets};
use vauban_storage::contract::Digest;

use super::denials::{Affordance, LicenceShortfallView, Problem, WaiveAffordance, caller, problem};
use super::supplied_composition::SuppliedCompositionView;
use super::waivers::CONSEQUENCES;
use crate::application::port::{Attachments, ForeseeJudgement, WaiverAccess};
use crate::application::{RepositoryVerdict, VerdictReading, artefact_verdicts};
use crate::domain::{JudgedFinding, UnevaluableReason, Verdict};

const ARTEFACT_VERDICTS: &str = "/api/artefacts/{digest}/verdicts";

/// What the verdict route answers from.
pub struct ArtefactVerdictsApi<P, J, B, W, T, C, S> {
    placements: P,
    judging: J,
    attachments: B,
    waivers: W,
    targets: T,
    compared: C,
    sessions: S,
}

impl<P, J, B, W, T, C, S> ArtefactVerdictsApi<P, J, B, W, T, C, S> {
    pub fn new(
        placements: P,
        judging: J,
        attachments: B,
        waivers: W,
        targets: T,
        compared: C,
        sessions: S,
    ) -> Self {
        Self {
            placements,
            judging,
            attachments,
            waivers,
            targets,
            compared,
            sessions,
        }
    }
}

type Shared<P, J, B, W, T, C, S> = State<Arc<ArtefactVerdictsApi<P, J, B, W, T, C, S>>>;

/// The versions of every input the verdict was judged on.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerdictAsOfView {
    policy_version: i64,
    advisory_set: i64,
    waiver_set: i64,
}

/// A finding the verdict was judged on: which advisory affects which component, how severe
/// policy judged it, and the waiver that kept it from refusing, if one did.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerdictFindingView {
    #[schema(example = "CVE-2026-1234")]
    advisory: String,
    #[schema(example = "pkg:deb/debian/openssl@3.0.9-1")]
    component: String,
    /// `low`, `medium`, `high` or `critical`; a severity the feed does not state is critical.
    #[schema(example = "high")]
    severity: &'static str,
    /// The waiver covering it, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    waived_by: Option<uuid::Uuid>,
}

impl From<JudgedFinding> for VerdictFindingView {
    fn from(judged: JudgedFinding) -> Self {
        Self {
            advisory: judged.finding.advisory,
            component: judged.finding.component,
            severity: judged.finding.severity.as_str(),
            waived_by: judged.waived_by,
        }
    }
}

/// Why a pull would be refused: the rule, the finding behind it, and the denial it was kept as.
#[derive(Debug, Serialize, ToSchema)]
pub struct VerdictRefusalView {
    /// The denial's permanent address, `dn_…`, resolved through the home's `denial` template;
    /// absent for a refusal foreseen but not yet met.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "dn_01936f3c2a7b7c4e9d1f2a3b4c5d6e7f")]
    reference: Option<String>,
    #[schema(example = "no-critical")]
    rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    /// Why the component's licence refused it, for a licence rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    licence: Option<LicenceShortfallView>,
}

/// The verdict a pull from one repository would meet. `unevaluable` is a third state: a pull is
/// served, never refused, for it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct RepositoryVerdictView {
    #[schema(example = "released/app")]
    repository: String,
    /// `compliant`, `non-compliant`, `unevaluable`, `pending` while its composition is not
    /// recorded or not matched, `given-up` once either failed for good, `attached`: signatures
    /// or attestations, served beside the image they are about and not judged, or
    /// `judged-by-image`: an index read by reference has no verdict of its own; each image it lists
    /// is judged on its own, in `images`.
    #[schema(example = "non-compliant")]
    verdict: &'static str,
    as_of: VerdictAsOfView,
    /// The image it is served beside, present when attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    attached_to: Option<String>,
    /// Present when non-compliant.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<VerdictRefusalView>,
    /// Why it could not be judged, when it was not: `composition-unknown`,
    /// `composition-not-recorded`, `findings-not-matched`, `attachments-not-read`, `composition-given-up`,
    /// `matching-given-up`, `composition-partial`, `provenance-unverifiable` or
    /// `policy-inputs-unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    unevaluable: Option<&'static str>,
    /// The findings it was judged on, waived ones included.
    findings: Vec<VerdictFindingView>,
    /// Absent where no component is recorded of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<ComparisonView>,
    /// The signed SBOM it was judged on; absent unless Vauban could not read it and its policy accepts
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    supplied: Option<SuppliedCompositionView>,
    /// How its signatures stood under the trust of the repository holding it; absent when nothing
    /// was judged of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<VerdictSignatureView>,
    /// Present when the provenance judged is that of an index listing the artefact, not its own:
    /// that index's digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance_index: Option<String>,
    affordances: VerdictAffordances,
}

/// How many components the artefact holds, each at each path, and how many of them were not compared
/// with any advisory: the install holds none for their ecosystem, or for their distribution's release.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonView {
    #[schema(example = 101)]
    components: u64,
    #[schema(example = 101)]
    uncompared: u64,
    /// What those come from, as people name it, where Vauban knows a name for it.
    #[schema(example = json!(["Ubuntu"]))]
    uncompared_systems: Vec<String>,
}

impl From<Comparison> for ComparisonView {
    fn from(comparison: Comparison) -> Self {
        Self {
            components: comparison.components,
            uncompared: comparison.uncompared,
            uncompared_systems: comparison.uncompared_systems,
        }
    }
}

/// How an artefact's signatures stood: `trusted`, with the signer and whether the log only
/// promised to include its signature, `trusted-key` with the key's fingerprint, or why none was:
/// `unsigned`, `upstream-not-asked`, `signed-by-untrusted`, `signed-with-untrusted-key`,
/// `check-under-way`, `algorithm-not-accepted`, `log-algorithm-not-accepted`, `algorithm-not-known`, or
/// `keys-not-verified` as an earlier version kept it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerdictSignatureView {
    #[schema(example = "trusted")]
    standing: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    /// Present for a trusted signature: true when no proof of its inclusion in the log was kept,
    /// only the log's signed promise.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_promised_only: Option<bool>,
    /// Present for a signature made with a key the repository trusts: that key's fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "sha256:921f1ae0c5c1d0e9b4e7b1a1f0f8f3c2d9e4a7b6c5d4e3f2a1b0c9d8e7f69577")]
    key_fingerprint: Option<String>,
    /// Present when the standing is that of an index listing the artefact, not its own: that
    /// index's digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<String>,
    /// The algorithm the repository does not accept, of the signature's key or of its log.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "ecdsa-p256")]
    algorithm: Option<String>,
}

impl From<SignatureStanding> for VerdictSignatureView {
    fn from(standing: SignatureStanding) -> Self {
        match standing {
            SignatureStanding::Trusted {
                identity,
                issuer,
                is_promised_only,
            } => Self {
                standing: "trusted",
                identity: Some(identity),
                issuer: Some(issuer),
                is_promised_only: Some(is_promised_only),
                key_fingerprint: None,
                index: None,
                algorithm: None,
            },
            SignatureStanding::TrustedKey { fingerprint } => Self {
                standing: "trusted-key",
                identity: None,
                issuer: None,
                is_promised_only: None,
                key_fingerprint: Some(fingerprint),
                index: None,
                algorithm: None,
            },
            SignatureStanding::Untrusted(shortfall) => Self {
                standing: shortfall.as_str(),
                identity: shortfall.signer().map(|(identity, _)| identity.to_owned()),
                issuer: shortfall
                    .signer()
                    .and_then(|(_, issuer)| issuer.map(str::to_owned)),
                is_promised_only: None,
                key_fingerprint: None,
                index: None,
                algorithm: shortfall.algorithm().map(str::to_owned),
            },
        }
    }
}

/// What the caller may do next about this verdict, each present only when permitted and possible.
#[derive(Debug, Serialize, ToSchema)]
pub struct VerdictAffordances {
    /// Granting a waiver of the refusal's finding, offered to whoever may waive in the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    waive: Option<WaiveAffordance>,
    /// What that waiver would suppress, asked before granting it.
    #[serde(skip_serializing_if = "Option::is_none")]
    consequence: Option<Affordance>,
    /// Choosing where to promote it from this repository, offered to whoever may promote it into
    /// some target; each target judges it under its own policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    promote: Option<Affordance>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactVerdictsView {
    verdicts: Vec<RepositoryVerdictView>,
}

fn reason(reason: UnevaluableReason) -> &'static str {
    match reason {
        UnevaluableReason::CompositionUnknown => "composition-unknown",
        UnevaluableReason::CompositionNotRecorded => "composition-not-recorded",
        UnevaluableReason::FindingsNotMatched => "findings-not-matched",
        UnevaluableReason::AttachmentsNotRead => "attachments-not-read",
        UnevaluableReason::CompositionGivenUp => "composition-given-up",
        UnevaluableReason::MatchingGivenUp => "matching-given-up",
        UnevaluableReason::CompositionPartial => "composition-partial",
        UnevaluableReason::ProvenanceUnverifiable => "provenance-unverifiable",
        UnevaluableReason::PolicyInputsUnavailable => "policy-inputs-unavailable",
    }
}

impl RepositoryVerdictView {
    pub(super) fn of(judged: RepositoryVerdict, now: OffsetDateTime) -> Self {
        let key = judged.verdict.key();
        let promote = judged
            .is_promotable
            .then(|| promotion_targets(&key.artefact_digest, &judged.repository));
        let as_of = VerdictAsOfView {
            policy_version: key.policy_version,
            advisory_set: key.advisory_set_version,
            waiver_set: key.waiver_set_version,
        };
        let (verdict, refusal, unevaluable) = match judged.decision {
            PullDecision::Serve if judged.attached_to.is_some() => ("attached", None, None),
            PullDecision::Serve => ("compliant", None, None),
            PullDecision::Refuse(refusal) => (
                "non-compliant",
                Some(VerdictRefusalView {
                    reference: judged
                        .is_kept
                        .then(|| refusal.reference.as_str().to_owned()),
                    rule: refusal.rule,
                    advisory: refusal.advisory,
                    component: refusal.component,
                    licence: match &judged.verdict {
                        Verdict::NonCompliant { denial, .. } => LicenceShortfallView::of(denial),
                        _ => None,
                    },
                }),
                None,
            ),
            PullDecision::RefuseCompositionNotRecorded | PullDecision::RefuseUnjudged => {
                ("pending", None, unevaluable_reason(&judged.verdict))
            }
            PullDecision::RefuseGivenUp(_) => {
                ("given-up", None, unevaluable_reason(&judged.verdict))
            }
            PullDecision::ServeUnevaluated | PullDecision::RefuseUnavailable => {
                ("unevaluable", None, unevaluable_reason(&judged.verdict))
            }
        };
        Self {
            repository: judged.repository,
            verdict,
            as_of,
            attached_to: judged.attached_to.map(|image| image.to_string()),
            refusal,
            unevaluable,
            findings: judged
                .findings
                .into_iter()
                .map(VerdictFindingView::from)
                .collect(),
            comparison: judged.comparison.map(ComparisonView::from),
            supplied: judged.supplied.map(SuppliedCompositionView::from),
            signature: judged.signature.map(|standing| VerdictSignatureView {
                index: judged.signed_index,
                ..VerdictSignatureView::from(standing)
            }),
            provenance_index: judged.provenance_index,
            affordances: VerdictAffordances {
                consequence: judged.waivable.is_some().then(|| Affordance {
                    method: "POST",
                    href: CONSEQUENCES.to_owned(),
                }),
                waive: judged
                    .waivable
                    .map(|finding| WaiveAffordance::of(finding, now)),
                promote,
            },
        }
    }
}

impl RepositoryVerdictView {
    /// The verdict of an index whose images are each judged on their own.
    pub(super) fn judged_by_image(self) -> Self {
        Self {
            verdict: "judged-by-image",
            unevaluable: None,
            ..self
        }
    }
}

/// Where the caller chooses a target to promote `digest` into from `source`.
fn promotion_targets(digest: &str, source: &str) -> Affordance {
    Affordance {
        method: "GET",
        href: format!(
            "{}?from={source}",
            PROMOTION_TARGETS.replace("{digest}", digest)
        ),
    }
}

/// Why the verdict could not be judged; none for a verdict a pull serves unevaluated otherwise.
fn unevaluable_reason(verdict: &Verdict) -> Option<&'static str> {
    match verdict {
        Verdict::Unevaluable { reason: why, .. } => Some(reason(*why)),
        _ => None,
    }
}

/// One answer for an artefact never held and one the caller may read nowhere.
pub(super) fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:verdicts-unavailable",
        "The artefact's verdicts cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = "/api/artefacts/{digest}/verdicts",
    operation_id = "read_artefact_verdicts",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "Its verdict in each repository the caller may read", body = ArtefactVerdictsView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The verdicts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, J, B, W, T, C, S>(
    State(api): Shared<P, J, B, W, T, C, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    J: ForeseeJudgement,
    B: Attachments,
    W: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    let now = OffsetDateTime::now_utc();
    let judged = artefact_verdicts(
        &api.placements,
        &VerdictReading {
            judging: &api.judging,
            attachments: &api.attachments,
            access: &api.waivers,
            targets: &api.targets,
            compared: &api.compared,
        },
        &caller,
        &digest,
        now,
    )
    .await;
    match judged {
        Ok(Some(verdicts)) => Json(ArtefactVerdictsView {
            verdicts: verdicts
                .into_iter()
                .map(|judged| RepositoryVerdictView::of(judged, now))
                .collect(),
        })
        .into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "an artefact's verdicts could not be read");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

pub fn artefact_verdicts_router<P, J, B, W, T, C, S>(
    api: ArtefactVerdictsApi<P, J, B, W, T, C, S>,
) -> Router
where
    P: ArtefactPlacements + 'static,
    J: ForeseeJudgement + 'static,
    B: Attachments + 'static,
    W: WaiverAccess + 'static,
    T: PromotionTargets + 'static,
    C: ComparedComponents + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_VERDICTS, get(read::<P, J, B, W, T, C, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(read))]
pub(super) struct ArtefactVerdictsDocument;
