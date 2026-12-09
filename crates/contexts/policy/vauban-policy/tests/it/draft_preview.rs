//! What a draft policy would refuse across every declared repository, judged as a pull would be,
//! keeping neither the draft nor a verdict.

use std::collections::HashMap;
use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::contract::{AdvisorySetUnavailable, CurrentAdvisorySet};
use vauban_policy::application::port::{
    DecideUnderDraft, Policies, PoliciesError, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::application::{
    DraftImpact, DraftPreview, DraftPreviewError, JudgingError, RepositoryCount,
};
use vauban_policy::domain::{
    AuthoredRule, Decision, Denial, Policy, Rule, Severity, UnevaluableReason,
};
use vauban_policy_contract::RuleCount;
use vauban_registry::contract::{
    ActivityError, ArtefactActivity, Holding, HoldingsError, RepositoryHoldings,
};
use vauban_storage::contract::Digest;

const NEVER: &str = "a preview changes nothing";
const HUB: (Uuid, &str) = (Uuid::from_u128(7), "remote/hub");
const LOCAL: (Uuid, &str) = (Uuid::from_u128(8), "local");
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);
const AT: OffsetDateTime = datetime!(2026-12-09 10:00 UTC);
const ADVISORY_SET: i64 = 12;

fn digest(name: &str) -> Digest {
    format!("sha256:{name:0>64}").parse().expect("a digest")
}

fn holding((authority, declared): (Uuid, &str), name: &str, is_released: bool) -> Holding {
    Holding {
        digest: digest(name),
        repository: format!("{declared}/library/{name}"),
        authority,
        is_released,
        pushed_at: PUSHED_AT,
    }
}

fn refused_by(rule: &str) -> Decision {
    Decision::NonCompliant(Box::new(Denial::mint(
        rule.to_owned(),
        "alice".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    )))
}

fn in_force() -> Policy {
    Policy::new(vec![AuthoredRule {
        id: "worst-findings".to_owned(),
        rule: Rule::SeverityThreshold {
            minimum: Severity::Critical,
        },
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
    }])
    .expect("distinct rule identifiers")
}

fn draft() -> String {
    in_force().to_text().replace("critical", "high")
}

struct Declared(Option<Vec<(Uuid, String)>>);

fn declared() -> Declared {
    Declared(Some(vec![
        (HUB.0, HUB.1.to_owned()),
        (LOCAL.0, LOCAL.1.to_owned()),
    ]))
}

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        self.0
            .clone()
            .ok_or_else(|| RepositoryNamesError("the names are down".into()))
    }
}

/// What each declared repository holds, or a failure to read them.
struct Holdings(Option<HashMap<String, Vec<Holding>>>);

fn holdings(held: Vec<Holding>) -> Holdings {
    let mut by_declared = HashMap::<String, Vec<Holding>>::new();
    for holding in held {
        let declared = [HUB, LOCAL]
            .into_iter()
            .find(|(authority, _)| *authority == holding.authority)
            .expect("held under a declared repository")
            .1;
        by_declared
            .entry(declared.to_owned())
            .or_default()
            .push(holding);
    }
    Holdings(Some(by_declared))
}

impl RepositoryHoldings for Holdings {
    async fn held_under(&self, authority: &str) -> Result<Vec<Holding>, HoldingsError> {
        let held = self
            .0
            .as_ref()
            .ok_or_else(|| HoldingsError("the holdings are down".into()))?;
        Ok(held.get(authority).cloned().unwrap_or_default())
    }
}

/// The digests pulled lately.
struct Pulls(Vec<Digest>);

impl ArtefactActivity for Pulls {
    async fn pulled_since(
        &self,
        _: &str,
        digests: &[Digest],
        _: OffsetDateTime,
    ) -> Result<Vec<Digest>, ActivityError> {
        Ok(digests
            .iter()
            .filter(|digest| self.0.contains(digest))
            .cloned()
            .collect())
    }
}

/// Decides each artefact as the test says, remembering the draft and the repository it was asked.
#[derive(Default)]
struct Decide {
    decisions: HashMap<String, Decision>,
    asked: Mutex<Vec<(Policy, String, Uuid)>>,
}

impl Decide {
    fn of(decisions: Vec<(&str, Decision)>) -> Self {
        Self {
            decisions: decisions
                .into_iter()
                .map(|(name, decision)| (digest(name).to_string(), decision))
                .collect(),
            ..Self::default()
        }
    }
}

impl DecideUnderDraft for &Decide {
    async fn decide_under(
        &self,
        draft: &Policy,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Decision, JudgingError> {
        self.asked.lock().expect("unpoisoned").push((
            draft.clone(),
            repository.to_owned(),
            authority,
        ));
        self.decisions
            .get(&digest.to_string())
            .cloned()
            .ok_or_else(|| JudgingError("an input could not be read".into()))
    }
}

struct Sets;

impl CurrentAdvisorySet for Sets {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(ADVISORY_SET)
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        Ok(None)
    }
}

struct InForce;

impl Policies for InForce {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        Ok((3, in_force()))
    }
    async fn current_version(&self) -> Result<i64, PoliciesError> {
        unreachable!("the draft is read over the policy in force")
    }
    async fn supersede(&self, _: i64, _: &Policy) -> Result<i64, PoliciesError> {
        unreachable!("{NEVER}")
    }
}

fn preview(
    names: Declared,
    held: Holdings,
    pulls: Pulls,
    judging: &Decide,
) -> DraftPreview<Declared, Holdings, Pulls, &Decide, Sets, InForce> {
    DraftPreview {
        names,
        holdings: held,
        pulls,
        judging,
        advisory_sets: Sets,
        policies: InForce,
    }
}

async fn previewed(held: Vec<Holding>, pulls: Pulls, judging: &Decide) -> DraftImpact {
    preview(declared(), holdings(held), pulls, judging)
        .of(&draft(), "bob", AT)
        .await
        .expect("every input is readable")
}

#[tokio::test]
async fn a_draft_refuses_across_every_declared_repository_under_its_rules() {
    let judging = Decide::of(vec![
        ("a", refused_by("worst-findings")),
        ("b", refused_by("worst-findings")),
        ("c", Decision::Compliant),
    ]);
    let previewed = previewed(
        vec![
            holding(HUB, "a", false),
            holding(LOCAL, "b", false),
            holding(LOCAL, "c", false),
        ],
        Pulls(vec![]),
        &judging,
    )
    .await;

    assert_eq!(
        (
            previewed.impact.judged,
            previewed.impact.refused,
            previewed.impact.refused_by_rule
        ),
        (
            3,
            2,
            vec![RuleCount {
                rule: "worst-findings".to_owned(),
                artefacts: 2
            }]
        )
    );
}

#[tokio::test]
async fn refusals_are_counted_for_each_declared_repository_that_has_one() {
    let judging = Decide::of(vec![
        ("a", refused_by("worst-findings")),
        ("b", refused_by("worst-findings")),
        ("c", refused_by("worst-findings")),
    ]);
    let previewed = previewed(
        vec![
            holding(HUB, "a", false),
            holding(LOCAL, "b", false),
            holding(LOCAL, "c", false),
        ],
        Pulls(vec![]),
        &judging,
    )
    .await;

    assert_eq!(
        previewed.refused_by_repository,
        vec![
            RepositoryCount {
                repository: HUB.1.to_owned(),
                artefacts: 1
            },
            RepositoryCount {
                repository: LOCAL.1.to_owned(),
                artefacts: 2
            },
        ]
    );
}

#[tokio::test]
async fn a_declared_repository_nothing_is_refused_from_is_not_counted() {
    let judging = Decide::of(vec![
        ("a", refused_by("worst-findings")),
        ("b", Decision::Compliant),
    ]);
    let previewed = previewed(
        vec![holding(HUB, "a", false), holding(LOCAL, "b", false)],
        Pulls(vec![]),
        &judging,
    )
    .await;

    assert_eq!(
        previewed.refused_by_repository,
        vec![RepositoryCount {
            repository: HUB.1.to_owned(),
            artefacts: 1
        }]
    );
}

#[tokio::test]
async fn each_holding_is_decided_under_the_draft_read_over_the_policy_in_force() {
    let judging = Decide::of(vec![("a", Decision::Compliant)]);
    previewed(vec![holding(HUB, "a", false)], Pulls(vec![]), &judging).await;

    assert_eq!(
        *judging.asked.lock().expect("unpoisoned"),
        vec![(
            in_force()
                .import(&draft(), "bob", AT)
                .expect("a readable draft"),
            format!("{}/library/a", HUB.1),
            HUB.0
        )]
    );
}

#[tokio::test]
async fn an_unevaluable_holding_is_served_unevaluated_not_refused() {
    let judging = Decide::of(vec![(
        "a",
        Decision::Unevaluable(UnevaluableReason::CompositionUnknown),
    )]);
    let previewed = previewed(vec![holding(HUB, "a", false)], Pulls(vec![]), &judging).await;

    assert_eq!(
        (
            previewed.impact.refused,
            previewed.impact.served_unevaluated
        ),
        (0, 1)
    );
}

#[tokio::test]
async fn refused_holdings_are_split_into_pulled_lately_released_and_neither() {
    let judging = Decide::of(vec![
        ("a", refused_by("worst-findings")),
        ("b", refused_by("worst-findings")),
        ("c", refused_by("worst-findings")),
    ]);
    let previewed = previewed(
        vec![
            holding(HUB, "a", true),
            holding(HUB, "b", true),
            holding(LOCAL, "c", false),
        ],
        Pulls(vec![digest("a")]),
        &judging,
    )
    .await;

    assert_eq!(
        (
            previewed.impact.pulled_recently,
            previewed.impact.released,
            previewed.impact.neither
        ),
        (Some(1), 1, 1)
    );
}

#[tokio::test]
async fn the_preview_names_the_advisory_set_it_judged_under() {
    let judging = Decide::default();
    let previewed = previewed(vec![], Pulls(vec![]), &judging).await;

    assert_eq!(previewed.impact.advisory_set, ADVISORY_SET);
}

#[tokio::test]
async fn an_unreadable_draft_is_invalid_and_nothing_is_judged() {
    let judging = Decide::default();
    let outcome = preview(declared(), holdings(vec![]), Pulls(vec![]), &judging)
        .of("rules: [", "bob", AT)
        .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Invalid(_))));
}

#[tokio::test]
async fn the_preview_is_unavailable_when_the_declared_repositories_cannot_be_read() {
    let judging = Decide::default();
    let outcome = preview(Declared(None), holdings(vec![]), Pulls(vec![]), &judging)
        .of(&draft(), "bob", AT)
        .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Unavailable(_))));
}

#[tokio::test]
async fn the_preview_is_unavailable_when_the_holdings_cannot_be_read() {
    let judging = Decide::default();
    let outcome = preview(declared(), Holdings(None), Pulls(vec![]), &judging)
        .of(&draft(), "bob", AT)
        .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Unavailable(_))));
}

#[tokio::test]
async fn the_preview_is_unavailable_when_a_holding_cannot_be_decided() {
    let judging = Decide::default();
    let outcome = preview(
        declared(),
        holdings(vec![holding(HUB, "a", false)]),
        Pulls(vec![]),
        &judging,
    )
    .of(&draft(), "bob", AT)
    .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Unavailable(_))));
}
