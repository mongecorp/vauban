//! `/api/artefacts/{digest}/promotion-targets` and `…/promotion-preview`: where the caller may promote an artefact it reads, and
//! what policy would decide of that promotion now, recording nothing.

use std::collections::HashMap;

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_policy_contract::{
    DenialReference, PromotionDecision, PromotionPreview, Refusal, RefusalKind, Unevaluable,
};
use vauban_registry::application::PromotionPreviews;
use vauban_registry::application::port::{
    PromotedImages, PromotedImagesError, Promoting, ReadingError, Repositories, RepositoriesError,
};
use vauban_registry::contract::{
    ArtefactPlacements, NPM_TARBALL, Placement, PlacementsError, PromotionTargets,
};
use vauban_registry::domain::Upstream;
use vauban_registry::domain::{
    ListedManifest, Platform, PromotedImage, Repository, RepositoryId, RepositoryKind,
    RepositoryName, RepositoryRules, Unjudgeable, UnjudgeableReason, UpstreamOutcome,
    UpstreamStanding,
};
use vauban_registry::infrastructure::http::{ArtefactPromotionApi, artefact_promotion_router};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const PUSHED_AT: OffsetDateTime = datetime!(2026-12-01 09:00 UTC);

fn authority(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn placement(repository: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: authority(1),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: vec!["1.4.2".to_owned()],
        is_released: false,
        pushed_at: PUSHED_AT,
        aged_from: PUSHED_AT,
        package: None,
    }
}

fn npm_tarball(repository: &str) -> Placement {
    Placement {
        media_type: NPM_TARBALL.to_owned(),
        ..placement(repository)
    }
}

fn declared(n: u128, name: &str, is_immutable: bool) -> Repository {
    Repository::restore(
        RepositoryId::from_uuid(authority(n)),
        name.parse().expect("a repository name"),
        RepositoryKind::Local,
        Ecosystem::Oci,
        false,
        None,
        Vec::new(),
    )
    .with_rules(RepositoryRules {
        is_immutable,
        ..RepositoryRules::default()
    })
}

/// `team/app` holds the artefact; two released repositories and a mutable one are declared, and
/// the caller may promote into `releases/app` and `staging/app` only.
fn install() -> Vec<Repository> {
    vec![
        declared(1, "team/app", false),
        declared(2, "releases/app", true),
        declared(3, "releases/other", true),
        declared(4, "staging/app", false),
    ]
}

/// Where the caller may read the artefact: the registry's check, as a double.
struct Readable(Vec<Placement>);

impl ArtefactPlacements for Readable {
    async fn readable(
        &self,
        _: &Caller,
        digest: &Digest,
    ) -> Result<Vec<Placement>, PlacementsError> {
        Ok(if digest.to_string() == DIGEST {
            self.0.clone()
        } else {
            Vec::new()
        })
    }
}

struct Declared(Vec<Repository>);

impl Repositories for Declared {
    async fn create(&self, _: &Repository) -> Result<(), RepositoriesError> {
        unreachable!("a preview creates nothing")
    }

    async fn find(&self, wanted: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        Ok(self.0.iter().find(|kept| kept.name() == wanted).cloned())
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("a preview applies no retention")
    }

    async fn set_rules(
        &self,
        _: &RepositoryName,
        _: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        unreachable!("a preview changes no rule")
    }

    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        Ok(self.0.clone())
    }

    async fn record_upstream(
        &self,
        _: RepositoryId,
        _: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        unreachable!("a preview records no upstream outcome")
    }

    async fn upstream_standing(
        &self,
        _: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        unreachable!("a preview reads no upstream")
    }

    async fn upstream_standings(
        &self,
    ) -> Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError> {
        unreachable!("no repository is listed here")
    }

    async fn enable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("a preview enforces nothing")
    }

    async fn disable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("a preview enforces nothing")
    }

    async fn retire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn unretire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn declare_itself(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is declared here")
    }

    async fn set_upstream(
        &self,
        _: &RepositoryName,
        _: &Upstream,
    ) -> Result<(), RepositoriesError> {
        unreachable!("no upstream is declared here")
    }

    async fn set_members(
        &self,
        _: &RepositoryName,
        _: &[RepositoryName],
    ) -> Result<(), RepositoriesError> {
        unreachable!("no members are declared here")
    }
}

/// The caller may promote into the authorities given.
struct MayPromote(Vec<Uuid>);

impl Promoting for MayPromote {
    async fn may_promote(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&authority.as_uuid()))
    }
}

/// Policy's preview, deciding as the test says and remembering what it was asked.
#[derive(Clone)]
struct Foreseen {
    decision: PromotionDecision,
    asked: Arc<Mutex<Vec<(String, Uuid, OffsetDateTime)>>>,
}

impl Foreseen {
    fn deciding(decision: PromotionDecision) -> Self {
        Self {
            decision,
            asked: Arc::default(),
        }
    }
}

impl PromotionPreview for Foreseen {
    async fn foresee_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        _: &Digest,
        pushed_at: OffsetDateTime,
        _: Option<&Digest>,
    ) -> PromotionDecision {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .push((repository.to_owned(), authority, pushed_at));
        self.decision.clone()
    }
}

/// What the artefact is decided by here.
#[derive(Clone)]
enum DecidedBy {
    /// Itself, received when its placement says.
    Itself,
    /// The one image it lists.
    Listed(ListedManifest),
    /// Nothing, for this reason.
    Nothing(UnjudgeableReason),
}

impl PromotedImages for DecidedBy {
    async fn images_of(
        &self,
        _: &RepositoryName,
        digest: &Digest,
    ) -> Result<Vec<PromotedImage>, PromotedImagesError> {
        let listed = match self {
            DecidedBy::Itself => None,
            DecidedBy::Listed(listed) => Some(listed.clone()),
            DecidedBy::Nothing(reason) => {
                return Err(PromotedImagesError::Unjudgeable(Box::new(Unjudgeable {
                    reason: *reason,
                    listed: None,
                    missing: Vec::new(),
                })));
            }
        };
        Ok(vec![PromotedImage {
            digest: digest.clone(),
            aged_from: placement("team/app").pushed_at,
            listed,
        }])
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

/// The refusal, its rule's author named by policy as `name`, or not named.
fn named(name: Option<&str>) -> Refusal {
    Refusal {
        rule_author: "01a263f8-4343-7407-b44e-3b6f6a39c127".to_owned(),
        rule_author_name: name.map(str::to_owned),
        ..refusal()
    }
}

fn refusal() -> Refusal {
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: "a lead".to_owned(),
        rule_author_name: Some("a lead".to_owned()),
        rule_modified_at: datetime!(2026-11-01 09:00 UTC),
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:npm/rxjs@7.8.1".to_owned()),
        path: Some("app/node_modules/rxjs/package.json".to_owned()),
        explanation: None,
    }
}

async fn get(readable: Vec<Placement>, foreseen: &Foreseen, uri: &str) -> (StatusCode, Value) {
    get_in(install(), readable, DecidedBy::Itself, foreseen, uri).await
}

/// As [`get`], over the repositories `installed`, of an artefact decided by what `decided_by` says.
async fn get_in(
    installed: Vec<Repository>,
    readable: Vec<Placement>,
    decided_by: DecidedBy,
    foreseen: &Foreseen,
    uri: &str,
) -> (StatusCode, Value) {
    let router = artefact_promotion_router(ArtefactPromotionApi::new(
        Readable(readable),
        Declared(installed),
        MayPromote(vec![authority(2), authority(4)]),
        decided_by,
        foreseen.clone(),
        Session,
    ));
    let request = Request::get(uri)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn targets_of(digest: &str, from: &str) -> String {
    format!("/api/artefacts/{digest}/promotion-targets?from={from}")
}

fn preview_of(digest: &str, from: &str, to: &str) -> String {
    format!("/api/artefacts/{digest}/promotion-preview?from={from}&to={to}")
}

#[tokio::test]
async fn lists_the_released_repositories_the_caller_may_promote_into_each_with_its_preview() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let answer = get(
        vec![placement("team/app")],
        &foreseen,
        &targets_of(DIGEST, "team/app"),
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "targets": [{
                    "repository": "releases/app",
                    "links": {
                        "preview": {
                            "method": "GET",
                            "href": preview_of(DIGEST, "team/app", "releases/app"),
                        },
                        "promote": {
                            "method": "POST",
                            "href": "/api/promotions",
                            "prefill": {
                                "source": "team/app",
                                "target": "releases/app",
                                "digest": DIGEST,
                            },
                        },
                    },
                }],
            })
        )
    );
}

#[tokio::test]
async fn says_a_target_is_declared_immutable_where_the_caller_may_promote_only_into_others() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);
    let installed = vec![
        declared(1, "team/app", false),
        declared(4, "staging/app", false),
    ];

    let answer = get_in(
        installed,
        vec![placement("team/app")],
        DecidedBy::Itself,
        &foreseen,
        &targets_of(DIGEST, "team/app"),
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "targets": [],
                "explanation": "Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable.",
            })
        )
    );
}

#[tokio::test]
async fn says_no_other_repository_is_declared_immutable_where_the_source_is_the_only_one() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);
    let installed = vec![
        declared(2, "releases/app", true),
        declared(4, "staging/app", false),
    ];

    let (_, answer) = get_in(
        installed,
        vec![placement("releases/app")],
        DecidedBy::Itself,
        &foreseen,
        &targets_of(DIGEST, "releases/app"),
    )
    .await;

    assert_eq!(
        answer["explanation"],
        "Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable."
    );
}

/// The caller may promote into the authorities given, and each authority asked about is kept.
struct AskedAbout {
    may: Vec<Uuid>,
    asked: Arc<Mutex<Vec<Uuid>>>,
}

impl Promoting for AskedAbout {
    async fn may_promote(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        self.asked
            .lock()
            .expect("the asked list")
            .push(authority.as_uuid());
        Ok(self.may.contains(&authority.as_uuid()))
    }
}

#[tokio::test]
async fn asks_the_right_to_promote_only_into_released_repositories_once_one_is_a_target() {
    let asked = Arc::new(Mutex::new(Vec::new()));

    PromotionPreviews {
        placements: Readable(vec![placement("team/app")]),
        repositories: Declared(install()),
        promoting: AskedAbout {
            may: vec![authority(2), authority(4)],
            asked: asked.clone(),
        },
        images: DecidedBy::Itself,
        preview: Foreseen::deciding(PromotionDecision::Promote),
    }
    .targets(
        &Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7))),
        &DIGEST.parse().expect("a digest"),
        "team/app",
    )
    .await
    .expect("where it may be promoted is readable");

    assert_eq!(
        *asked.lock().expect("the asked list"),
        vec![authority(2), authority(3)]
    );
}

#[tokio::test]
async fn says_nothing_more_where_the_caller_may_promote_nowhere() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);
    let installed = vec![
        declared(1, "team/app", false),
        declared(3, "releases/other", true),
    ];

    let answer = get_in(
        installed,
        vec![placement("team/app")],
        DecidedBy::Itself,
        &foreseen,
        &targets_of(DIGEST, "team/app"),
    )
    .await;

    assert_eq!(answer, (StatusCode::OK, json!({ "targets": [] })));
}

#[tokio::test]
async fn a_retired_target_is_previewed_but_offers_no_promotion() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);
    let mut installed = install();
    installed[1] = declared(2, "releases/app", true).with_retirement(true);

    let (_, answer) = get_in(
        installed,
        vec![placement("team/app")],
        DecidedBy::Itself,
        &foreseen,
        &targets_of(DIGEST, "team/app"),
    )
    .await;

    let links = &answer["targets"][0]["links"];
    assert_eq!(
        (links.get("preview").is_some(), links.get("promote")),
        (true, None)
    );
}

#[tokio::test]
async fn foresees_a_promotion_policy_would_allow() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let answer = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "from": "team/app", "to": "releases/app", "decision": "promotable" })
        )
    );
}

#[tokio::test]
async fn foresees_a_refusal_with_the_rule_and_the_finding_behind_it() {
    let foreseen = Foreseen::deciding(PromotionDecision::Refuse(refusal()));

    let answer = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "from": "team/app",
                "to": "releases/app",
                "decision": "refused",
                "refusal": {
                    "rule": "no-critical",
                    "ruleAuthor": "a lead",
                    "ruleAuthorName": "a lead",
                    "ruleModifiedAt": "2026-11-01T09:00:00Z",
                    "advisory": "CVE-2026-1234",
                    "component": "pkg:npm/rxjs@7.8.1",
                    "path": "app/node_modules/rxjs/package.json",
                },
            })
        )
    );
}

#[tokio::test]
async fn names_who_set_the_rule_a_promotion_would_be_refused_by() {
    let foreseen = Foreseen::deciding(PromotionDecision::Refuse(named(Some("dana"))));

    let (_, answer) = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(answer["refusal"]["ruleAuthorName"].as_str(), Some("dana"));
}

#[tokio::test]
async fn names_no_one_when_policy_names_no_one_for_the_foreseen_rule_s_author() {
    let foreseen = Foreseen::deciding(PromotionDecision::Refuse(named(None)));

    let (_, answer) = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(answer["refusal"].get("ruleAuthorName"), None);
}

#[tokio::test]
async fn foresees_a_refusal_of_an_artefact_that_cannot_be_judged_yet_with_why() {
    let foreseen = Foreseen::deciding(PromotionDecision::RefuseUnevaluable(
        Unevaluable::CompositionUnknown,
    ));

    let answer = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "from": "team/app",
                "to": "releases/app",
                "decision": "refused",
                "unevaluable": "composition-unknown",
            })
        )
    );
}

/// The preview of a multi-arch image decided by what `decided_by` says.
async fn preview_of_an_index(decided_by: DecidedBy, foreseen: &Foreseen) -> (StatusCode, Value) {
    let uri = preview_of(DIGEST, "team/app", "releases/app");
    let readable = vec![placement("team/app")];
    get_in(install(), readable, decided_by, foreseen, &uri).await
}

#[tokio::test]
async fn names_the_image_of_a_multi_arch_image_that_would_be_refused() {
    let foreseen = Foreseen::deciding(PromotionDecision::Refuse(refusal()));
    let arm64 = DecidedBy::Listed(ListedManifest {
        digest: DIGEST.parse().expect("a digest"),
        platform: Some(Platform {
            os: "linux".to_owned(),
            architecture: "arm64".to_owned(),
            variant: Some("v8".to_owned()),
        }),
    });

    let (_, preview) = preview_of_an_index(arm64, &foreseen).await;

    assert_eq!(
        (&preview["refusal"]["rule"], &preview["image"]),
        (
            &json!("no-critical"),
            &json!({ "digest": DIGEST, "platform": "linux/arm64/v8" })
        )
    );
}

#[tokio::test]
async fn foresees_a_refusal_of_a_multi_arch_image_that_lists_no_image() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let nothing = DecidedBy::Nothing(UnjudgeableReason::ListsNoImage);

    let (_, preview) = preview_of_an_index(nothing, &foreseen).await;

    assert_eq!(
        (&preview["decision"], &preview["unevaluable"]),
        (&json!("refused"), &json!("lists-no-image"))
    );
}

#[tokio::test]
async fn foresees_a_refusal_over_attestations_too_large_with_how_large_they_may_be() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    for (reason, said, read_at_most) in [
        (
            UnjudgeableReason::AttestationTooLarge,
            "attestation-too-large",
            268_435_456,
        ),
        (
            UnjudgeableReason::AttestationsTooLarge,
            "attestations-too-large",
            1_073_741_824,
        ),
    ] {
        let (_, preview) = preview_of_an_index(DecidedBy::Nothing(reason), &foreseen).await;

        assert_eq!(
            (&preview["unevaluable"], &preview["readAtMost"]),
            (&json!(said), &json!(read_at_most))
        );
    }
}

#[tokio::test]
async fn asks_policy_about_the_target_with_the_time_the_source_received_the_artefact() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(
        *foreseen.asked.lock().expect("the record is not poisoned"),
        vec![("releases/app".to_owned(), authority(2), PUSHED_AT)]
    );
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_it_answers_an_unknown_one() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let unreadable = get(
        Vec::new(),
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;
    let unknown = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(UNHELD, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(unreadable, unknown);
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_target_the_caller_may_not_promote_into_as_it_answers_an_undeclared_one() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let refused = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/other"),
    )
    .await;
    let undeclared = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/nowhere"),
    )
    .await;

    assert_eq!(refused, undeclared);
    assert_eq!(undeclared.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn foresees_nothing_when_policy_could_not_be_asked() {
    let foreseen = Foreseen::deciding(PromotionDecision::RefuseUnavailable);

    let (status, _) = get(
        vec![placement("team/app")],
        &foreseen,
        &preview_of(DIGEST, "team/app", "releases/app"),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn answers_the_promotion_targets_of_an_npm_tarball_as_those_of_an_unknown_artefact() {
    let foreseen = Foreseen::deciding(PromotionDecision::Promote);

    let (status, _) = get(
        vec![npm_tarball("team/app")],
        &foreseen,
        &targets_of(DIGEST, "team/app"),
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Whether the caller may promote the artefact, read in `source`, anywhere, among `declared`.
async fn has_target(declared: Vec<Repository>, may_promote: Vec<Uuid>, source: &str) -> bool {
    has_target_of(placement("team/app"), declared, may_promote, source).await
}

/// As [`has_target`], for the artefact `held` as it is.
async fn has_target_of(
    held: Placement,
    declared: Vec<Repository>,
    may_promote: Vec<Uuid>,
    source: &str,
) -> bool {
    PromotionPreviews {
        placements: Readable(vec![held]),
        repositories: Declared(declared),
        promoting: MayPromote(may_promote),
        images: DecidedBy::Itself,
        preview: Foreseen::deciding(PromotionDecision::Promote),
    }
    .has_target(
        &Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7))),
        &DIGEST.parse().expect("a digest"),
        source,
    )
    .await
    .expect("where it may be promoted is readable")
}

#[tokio::test]
async fn has_a_target_where_the_caller_may_promote_into_a_released_repository() {
    assert!(has_target(install(), vec![authority(2)], "team/app").await);
}

#[tokio::test]
async fn has_no_target_where_the_caller_may_promote_into_no_released_repository() {
    assert!(!has_target(install(), vec![authority(4)], "team/app").await);
}

#[tokio::test]
async fn has_no_target_where_no_released_repository_is_declared() {
    let unreleased = vec![
        declared(1, "team/app", false),
        declared(4, "staging/app", false),
    ];

    assert!(!has_target(unreleased, vec![authority(1), authority(4)], "team/app").await);
}

#[tokio::test]
async fn has_no_target_from_a_repository_the_caller_does_not_read_it_in() {
    assert!(!has_target(install(), vec![authority(2)], "releases/other").await);
}

#[tokio::test]
async fn has_no_target_for_an_npm_tarball() {
    assert!(
        !has_target_of(
            npm_tarball("team/app"),
            install(),
            vec![authority(2)],
            "team/app"
        )
        .await
    );
}

#[tokio::test]
async fn has_no_target_for_an_artefact_of_a_media_type_no_manifest_has() {
    let unknown = Placement {
        media_type: "application/vnd.example.package+zip".to_owned(),
        ..placement("team/app")
    };

    assert!(!has_target_of(unknown, install(), vec![authority(2)], "team/app").await);
}
