//! `/api/denials/{reference}`: a refusal's permanent address, the one a CLI error prints.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{Caller, PrincipalId, PrincipalNames, Sessions};
use vauban_intel::contract::BaseScore;

use super::supplied_composition::SuppliedCompositionView;
use super::waivers::{CONSEQUENCES, ScopeView, WAIVERS};
use crate::application::port::{DenialAccess, Denials, StandingVerdicts};
use crate::application::{
    AuthorNames, CurrentOutcome, CurrentVerdict, ReadDenial, Standing, WaivableFinding,
    author_names, read_denial,
};
use vauban_provenance::contract::SignatureShortfall;

use crate::domain::{
    Denial, DenialRef, LicenceShortfall, ProvenanceShortfall, RefusalKind, Waiver, as_a_sentence,
};

/// Where provenance answers whom a declared repository trusts.
const REPOSITORY_TRUST: &str = "/api/repository-trust";

pub const DENIAL: &str = "/api/denials/{reference}";

type Shared<D, A, V, S, N> = Arc<DenialsApi<D, A, V, S, N>>;

/// What the denial routes answer from.
pub struct DenialsApi<D, A, V, S, N> {
    denials: D,
    access: A,
    verdicts: V,
    sessions: S,
    names: N,
}

impl<D, A, V, S, N> DenialsApi<D, A, V, S, N> {
    pub fn new(denials: D, access: A, verdicts: V, sessions: S, names: N) -> Self {
        Self {
            denials,
            access,
            verdicts,
            sessions,
            names,
        }
    }
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DenialLinks {
    #[serde(rename = "self")]
    own: Affordance,
    /// Granting a waiver of the finding, offered only to whoever may waive in its repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    waive: Option<WaiveAffordance>,
    /// What that waiver would suppress, asked before granting it.
    #[serde(skip_serializing_if = "Option::is_none")]
    consequence: Option<Affordance>,
    /// Whom the repository that judged the signatures trusts, for a refusal requiring one, offered
    /// to whoever is signed in, as only they may read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    trust: Option<Affordance>,
}

/// Where the trust of the declared repository `trusting` is read.
fn trust_of(trusting: &str) -> Affordance {
    Affordance {
        method: "GET",
        href: format!("{REPOSITORY_TRUST}/{trusting}"),
    }
}

/// `POST` a waiver, prefilled with the finding the refusal names; the caller adds why and until when.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaiveAffordance {
    #[schema(example = "POST")]
    method: &'static str,
    #[schema(example = "/api/waivers")]
    href: &'static str,
    /// The latest day the waiver may expire on.
    #[schema(format = Date, example = "2027-01-05")]
    latest_expiry: String,
    prefill: WaiverPrefill,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WaiverPrefill {
    #[schema(example = "CVE-2026-1234")]
    advisory: String,
    scope: ScopeView,
    #[schema(example = "team-a/api")]
    repository: String,
}

impl WaiveAffordance {
    pub(super) fn of(finding: WaivableFinding, now: OffsetDateTime) -> Self {
        Self {
            method: "POST",
            href: WAIVERS,
            latest_expiry: Waiver::latest_expiry(now).to_string(),
            prefill: WaiverPrefill {
                advisory: finding.advisory,
                scope: ScopeView::Finding {
                    artefact: finding.artefact,
                    component: finding.component,
                },
                repository: finding.repository,
            },
        }
    }
}

/// Why something may not pass: the rule that fired, the finding behind it, who set the rule and
/// when.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DenialView {
    #[schema(example = "dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6")]
    reference: String,
    #[schema(example = "no-critical")]
    rule: String,
    /// The kind of rule that refused: `finding`, `licence`, `composition`, `components`,
    /// `age`, `advisory-data`, `signature` or `provenance`; `unknown` for a denial kept before its kind
    /// was recorded whose kind nothing it holds tells.
    #[schema(example = "provenance")]
    kind: &'static str,
    /// Who last changed the rule, as kept: a principal's id, or a name such as `vauban`.
    rule_author: String,
    /// The name that author signs in with now; absent when their principal was removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "operator")]
    rule_author_name: Option<String>,
    /// RFC 3339.
    rule_modified_at: String,
    /// Absent for a rule judging no advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "critical")]
    severity: Option<&'static str>,
    /// Whether the source of the finding states its severity; one it does not is counted as
    /// critical. Absent for a refusal naming no finding, or one kept before it was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_severity_stated: Option<bool>,
    /// Whether the source of the finding states its CVSS base score; one it does not is counted
    /// as 10.0. Absent for a refusal by another rule than a score rule, or one kept before it was
    /// recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_score_stated: Option<bool>,
    /// Whether the version of the component could be compared with the advisory's range; where it
    /// could not, the advisory may affect it. Absent for a refusal naming no finding, or one kept
    /// before it was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_version_compared: Option<bool>,
    /// The highest CVSS base score the advisory states; absent where it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 9.8)]
    score: Option<f64>,
    /// The version that fixes the finding, as known when it was judged.
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed_version: Option<String>,
    /// Why no signature was trusted, for a rule requiring one: `unsigned`,
    /// `upstream-not-asked` when the registry it comes from could not be asked for one,
    /// `signed-by-untrusted`, `signed-with-untrusted-key`, `check-under-way` while a declared key
    /// is being checked, `algorithm-not-accepted` or `log-algorithm-not-accepted` with that
    /// algorithm, `algorithm-not-known` until it is read, or `keys-not-verified` as an earlier version
    /// kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "signed-by-untrusted")]
    signature: Option<&'static str>,
    /// The identity of the untrusted signer, for a refusal `signed-by-untrusted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<String>,
    /// The issuer that vouched for that identity: with it, the signer not trusted.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by_issuer: Option<String>,
    /// The algorithm the repository does not accept, of the signature's key or of its log.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "ecdsa-p256")]
    signature_algorithm: Option<String>,
    /// Why no provenance counted, for a rule requiring one.
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<ProvenanceShortfallView>,
    /// Why the component's licence refused it, for a licence rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    licence: Option<LicenceShortfallView>,
    /// The signed SBOM the artefact was judged on, where Vauban could not read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    supplied: Option<SuppliedCompositionView>,
    /// The declared repository whose trust judged the signatures or the provenance, for a refusal
    /// requiring one: the repository judged, or the declared one above it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "acme/releases")]
    trust_declared_by: Option<String>,
    /// When the artefact's age is counted from, for a refusal for its age.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-11-01T09:00:00Z")]
    age_counted_from: Option<String>,
    /// The repository it was judged for. Absent, like what follows, for a denial kept before it
    /// was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    repository: Option<String>,
    /// The artefact's digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    artefact: Option<String>,
    /// The advisory set it was judged against.
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory_set: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standing: Option<DenialStandingView>,
    /// Whether a waiver can clear the refusal: only one naming a finding can.
    waivable: bool,
    links: DenialLinks,
}

/// Why a licence rule refused the component: `not-allowed`, with the licence as read, or
/// `undetermined`. Absent for a refusal kept before this was recorded.
#[derive(Debug, Serialize, ToSchema)]
pub struct LicenceShortfallView {
    #[schema(example = "not-allowed")]
    shortfall: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "GPL-3.0-only")]
    expression: Option<String>,
}

impl LicenceShortfallView {
    pub(super) fn of(denial: &Denial) -> Option<Self> {
        Some(match denial.licence.as_ref()? {
            LicenceShortfall::Undetermined => Self {
                shortfall: "undetermined",
                expression: None,
            },
            LicenceShortfall::NotAllowed { expression } => Self {
                shortfall: "not-allowed",
                expression: Some(expression.clone()),
            },
        })
    }
}

/// Why no SLSA provenance counted: `never-read-for-this-kind`, `none-attached`,
/// `upstream-not-asked` when the registry it comes from could not be asked for one, `unverified`,
/// `signed-by-untrusted` or `built-elsewhere`, with the attestation that came closest.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceShortfallView {
    #[schema(example = "built-elsewhere")]
    shortfall: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    attestation: Option<String>,
    /// A sentence, for `unverified`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "It is about another artefact.")]
    not_verified_because: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<ProvenanceSignerView>,
    /// What the provenance claims, for `built-elsewhere`.
    #[serde(skip_serializing_if = "Option::is_none")]
    builder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    /// What the rule requires, where it requires it.
    #[serde(skip_serializing_if = "Option::is_none")]
    required_builder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_source: Option<String>,
}

/// The identity a keyless certificate names, and the issuer that vouched.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProvenanceSignerView {
    identity: String,
    issuer: String,
}

impl From<ProvenanceShortfall> for ProvenanceShortfallView {
    fn from(shortfall: ProvenanceShortfall) -> Self {
        let none = Self {
            shortfall: "",
            attestation: None,
            not_verified_because: None,
            signed_by: None,
            builder: None,
            source: None,
            required_builder: None,
            required_source: None,
        };
        match shortfall {
            ProvenanceShortfall::NotReadForPackages => Self {
                shortfall: "never-read-for-this-kind",
                ..none
            },
            ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask,
                required_builder,
                required_source,
            } => Self {
                shortfall: if is_upstream_to_ask {
                    "upstream-not-asked"
                } else {
                    "none-attached"
                },
                required_builder,
                required_source,
                ..none
            },
            ProvenanceShortfall::Unverified {
                attestation,
                why,
                required_builder,
                required_source,
                ..
            } => Self {
                shortfall: "unverified",
                attestation: Some(attestation),
                not_verified_because: Some(as_a_sentence(&why)),
                required_builder,
                required_source,
                ..none
            },
            ProvenanceShortfall::SignedByUntrusted {
                attestation,
                identity,
                issuer,
            } => Self {
                shortfall: "signed-by-untrusted",
                attestation: Some(attestation),
                signed_by: Some(ProvenanceSignerView { identity, issuer }),
                ..none
            },
            ProvenanceShortfall::BuiltElsewhere {
                attestation,
                builder,
                source,
                required_builder,
                required_source,
            } => Self {
                shortfall: "built-elsewhere",
                attestation: Some(attestation),
                builder: Some(builder),
                source: Some(source),
                required_builder,
                required_source,
                ..none
            },
        }
    }
}

/// Whether the refusal still stands, refused alike under its current verdict, or the outcome has
/// since changed.
/// `unknown`: the artefact is no longer held there, is still being evaluated or cannot be judged
/// for now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum DenialStandingView {
    Stands { current: DenialCurrentVerdictView },
    Superseded { current: DenialCurrentVerdictView },
    Unknown,
}

/// The artefact's verdict in the same repository as it stands now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DenialCurrentVerdictView {
    verdict: DenialCurrentOutcomeView,
    advisory_set: i64,
    /// The refusal now in force, when the verdict refuses again and that refusal is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    denial: Option<Affordance>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DenialCurrentOutcomeView {
    Compliant,
    NonCompliant,
    Unevaluable,
}

impl From<Standing> for DenialStandingView {
    fn from(standing: Standing) -> Self {
        match standing {
            Standing::Stands(current) => Self::Stands {
                current: current.into(),
            },
            Standing::Superseded(current) => Self::Superseded {
                current: current.into(),
            },
            Standing::Unknown => Self::Unknown,
        }
    }
}

impl From<CurrentVerdict> for DenialCurrentVerdictView {
    fn from(current: CurrentVerdict) -> Self {
        let (verdict, denial) = match current.outcome {
            CurrentOutcome::Compliant => (DenialCurrentOutcomeView::Compliant, None),
            CurrentOutcome::NonCompliant(reference) => (
                DenialCurrentOutcomeView::NonCompliant,
                reference.as_ref().map(link_to),
            ),
            CurrentOutcome::Unevaluable => (DenialCurrentOutcomeView::Unevaluable, None),
        };
        Self {
            verdict,
            advisory_set: current.advisory_set,
            denial,
        }
    }
}

fn rfc3339(instant: OffsetDateTime) -> String {
    instant
        .format(&Rfc3339)
        .expect("a kept instant renders as RFC 3339")
}

fn link_to(reference: &DenialRef) -> Affordance {
    Affordance {
        method: "GET",
        href: DENIAL.replace("{reference}", reference.as_str()),
    }
}

impl DenialView {
    fn of(
        ReadDenial {
            denial,
            standing,
            waivable,
        }: ReadDenial,
        names: &AuthorNames,
        is_signed_in: bool,
        now: OffsetDateTime,
    ) -> Self {
        let is_waivable = denial.is_waivable();
        let signer = denial
            .signature
            .as_ref()
            .and_then(SignatureShortfall::signer);
        let kind = denial.refusal_kind().map_or("unknown", RefusalKind::as_str);
        let licence = LicenceShortfallView::of(&denial);
        let supplied = denial.supplied.clone().map(SuppliedCompositionView::from);
        let judged = denial.judged;
        Self {
            reference: denial.reference.as_str().to_owned(),
            rule: denial.rule,
            kind,
            rule_author_name: names.of(&denial.rule_author),
            rule_author: denial.rule_author,
            rule_modified_at: rfc3339(denial.rule_modified_at),
            advisory: denial.advisory,
            component: denial.component,
            path: denial.path,
            severity: denial.severity.map(|severity| severity.as_str()),
            is_severity_stated: denial.is_severity_stated,
            is_score_stated: denial.is_score_stated,
            is_version_compared: denial.is_version_compared,
            score: denial.score.map(BaseScore::value),
            fixed_version: denial.fixed_version,
            signature: denial
                .signature
                .as_ref()
                .map(|shortfall| shortfall.as_str()),
            signed_by: signer.map(|(identity, _)| identity.to_owned()),
            signed_by_issuer: signer.and_then(|(_, issuer)| issuer.map(str::to_owned)),
            licence,
            supplied,
            signature_algorithm: denial
                .signature
                .as_ref()
                .and_then(SignatureShortfall::algorithm)
                .map(str::to_owned),
            provenance: denial.provenance.map(ProvenanceShortfallView::from),
            trust_declared_by: denial.trusted_by.clone(),
            age_counted_from: denial.age_counted_from.map(rfc3339),
            repository: judged.as_ref().map(|judged| judged.repository.clone()),
            artefact: judged.as_ref().map(|judged| judged.artefact.clone()),
            advisory_set: judged.as_ref().map(|judged| judged.advisory_set),
            standing: standing.map(DenialStandingView::from),
            waivable: is_waivable,
            links: DenialLinks {
                own: link_to(&denial.reference),
                consequence: waivable.is_some().then(|| Affordance {
                    method: "POST",
                    href: CONSEQUENCES.to_owned(),
                }),
                waive: waivable.map(|finding| WaiveAffordance::of(finding, now)),
                trust: denial
                    .signature
                    .and(denial.trusted_by)
                    .filter(|_| is_signed_in)
                    .map(|trusting| trust_of(&trusting)),
            },
        }
    }
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: String,
    pub status: u16,
}

pub(super) fn problem(
    status: StatusCode,
    kind: &'static str,
    detail: impl Into<String>,
) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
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

/// Answered to a visitor where only whoever is signed in may read.
pub(super) fn session_required() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:session-required",
        "Sign in to continue.",
    )
}

/// One answer for a reference never minted and one the caller may not read, so the existence of a
/// refusal is never revealed.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:denial-unknown",
        "No denial you may read is known under this reference.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:denials-unavailable",
        "Denials cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = DENIAL,
    operation_id = "read_denial",
    tag = "denials",
    params(("reference" = String, Path, description = "The denial's permanent reference, `dn_…`")),
    responses(
        (status = 200, description = "The denial", body = DenialView),
        (status = 404, description = "No denial the caller may read is known under this reference", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Denials cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<D, A, V, S, N>(
    State(api): State<Shared<D, A, V, S, N>>,
    Path(reference): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: Denials,
    A: DenialAccess,
    V: StandingVerdicts,
    S: Sessions,
    N: PrincipalNames,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let read = read_denial(
        &api.denials,
        &api.access,
        &api.verdicts,
        &caller,
        &reference,
    );
    let denial = match read.await {
        Ok(Some(denial)) => denial,
        Ok(None) => return unknown(),
        Err(error) => {
            tracing::error!(%error, "a denial could not be read");
            return unavailable();
        }
    };
    let author = [denial.denial.rule_author.as_str()];
    let names = match author_names(&api.names, author).await {
        Ok(names) => names,
        Err(error) => {
            tracing::warn!(%error, "who set a denial's rule could not be named");
            AuthorNames::unread(author)
        }
    };
    let is_signed_in = caller.principal() != PrincipalId::ANONYMOUS;
    let now = OffsetDateTime::now_utc();
    Json(DenialView::of(denial, &names, is_signed_in, now)).into_response()
}

/// Who the session names, or the anonymous principal without one: an address a CLI prints is
/// readable as far as anonymous read reaches.
pub(super) async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Caller, ()> {
    let Some(cookies) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return Ok(Caller::anonymous());
    };
    match sessions.caller(cookies).await {
        Ok(caller) => Ok(caller.unwrap_or_else(Caller::anonymous)),
        Err(error) => {
            tracing::error!(%error, "the caller of a denial could not be told");
            Err(())
        }
    }
}

pub fn denials_router<D, A, V, S, N>(api: DenialsApi<D, A, V, S, N>) -> Router
where
    D: Denials + 'static,
    A: DenialAccess + 'static,
    V: StandingVerdicts + 'static,
    S: Sessions + 'static,
    N: PrincipalNames + 'static,
{
    Router::new()
        .route(DENIAL, get(read::<D, A, V, S, N>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read),
    tags((name = "denials", description = "A refusal's permanent address: the rule, the finding and who set the rule."))
)]
struct DenialsDocument;

/// The denial routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    DenialsDocument::openapi()
}
