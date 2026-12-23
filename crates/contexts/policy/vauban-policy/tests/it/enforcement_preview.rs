//! What enforcing policy on a repository would refuse among what it holds, judged as a pull
//! would be, keeping no verdict.

use std::collections::HashMap;
use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::contract::{AdvisorySetUnavailable, CurrentAdvisorySet};
use vauban_policy::application::port::{
    ArtefactEvaluation, EvaluationProgress, ForeseeVerdict, JudgeArtefact, VerdictCache,
    VerdictCacheError, VerdictKeys, VerdictKeysError,
};
use vauban_policy::application::{EnforcementPreview, JudgingError, PullEnforcement, PullLimits};
use vauban_policy::domain::{Denial, UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{Enforcement, Impact, ImpactPreview, PullDecision, RuleCount};
use vauban_registry::contract::{
    ActivityError, ArtefactActivity, Holding, HoldingCursor, HoldingsError, RepositoryHoldings,
};
use vauban_storage::contract::Digest;

use crate::attached::Attached;

const DECLARED: &str = "remote/hub";
const AUTHORITY: Uuid = Uuid::from_u128(7);
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);
const ADVISORY_SET: i64 = 12;

fn digest(name: &str) -> Digest {
    format!("sha256:{name:0>64}").parse().expect("a digest")
}

fn holding(name: &str, is_released: bool) -> Holding {
    Holding {
        digest: digest(name),
        repository: format!("{DECLARED}/library/{name}"),
        authority: AUTHORITY,
        is_released,
        aged_from: PUSHED_AT,
    }
}

fn key(name: &str) -> VerdictKey {
    VerdictKey {
        repository: format!("{DECLARED}/library/{name}"),
        artefact_digest: digest(name).to_string(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: ADVISORY_SET,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

fn refused_by(rule: &str, name: &str) -> Verdict {
    Verdict::NonCompliant {
        key: key(name),
        denial: Box::new(Denial::mint(
            rule.to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )),
    }
}

fn compliant(name: &str) -> Verdict {
    Verdict::Compliant { key: key(name) }
}

fn unevaluable(name: &str) -> Verdict {
    Verdict::Unevaluable {
        key: key(name),
        reason: UnevaluableReason::CompositionUnknown,
    }
}

/// What the declared repository holds, or a failure to read it.
struct Holdings(Option<Vec<Holding>>);

impl RepositoryHoldings for Holdings {
    async fn held_under(&self, authority: &str) -> Result<Vec<Holding>, HoldingsError> {
        assert_eq!(authority, DECLARED, "asked of the declared repository");
        self.0
            .clone()
            .ok_or_else(|| HoldingsError("the holdings are down".into()))
    }

    async fn held_after(
        &self,
        _: Option<&HoldingCursor>,
        _: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        unreachable!("enforcing is previewed over the whole repository")
    }
}

/// The digests pulled in the window, or a failure to read them; remembers since when it was asked.
struct Pulls {
    pulled: Option<Vec<Digest>>,
    asked_since: Mutex<Vec<OffsetDateTime>>,
}

impl Pulls {
    fn of(names: &[&str]) -> Self {
        Self {
            pulled: Some(names.iter().map(|name| digest(name)).collect()),
            asked_since: Mutex::new(Vec::new()),
        }
    }

    fn unreadable() -> Self {
        Self {
            pulled: None,
            asked_since: Mutex::new(Vec::new()),
        }
    }
}

impl ArtefactActivity for Pulls {
    async fn pulled_since(
        &self,
        _: &str,
        digests: &[Digest],
        since: OffsetDateTime,
    ) -> Result<Vec<Digest>, ActivityError> {
        self.asked_since.lock().expect("unpoisoned").push(since);
        let pulled = self
            .pulled
            .as_ref()
            .ok_or_else(|| ActivityError("the pulls are down".into()))?;
        Ok(digests
            .iter()
            .filter(|digest| pulled.contains(digest))
            .cloned()
            .collect())
    }
}

/// Foresees each artefact's verdict as the test says, remembering what it was asked.
#[derive(Default)]
struct Foresee {
    verdicts: HashMap<String, Verdict>,
    asked: Mutex<Vec<(String, Uuid, String, OffsetDateTime)>>,
}

impl Foresee {
    fn of(verdicts: Vec<(&str, Verdict)>) -> Self {
        Self {
            verdicts: verdicts
                .into_iter()
                .map(|(name, verdict)| (digest(name).to_string(), verdict))
                .collect(),
            ..Self::default()
        }
    }
}

impl ForeseeVerdict for Foresee {
    async fn foresee(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.asked.lock().expect("unpoisoned").push((
            repository.to_owned(),
            authority,
            digest.to_string(),
            pushed_at,
        ));
        self.verdicts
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

async fn previewed(holdings: Vec<Holding>, pulls: Pulls, judging: Foresee) -> Impact {
    previewed_with(Attached::default(), holdings, pulls, judging).await
}

async fn previewed_with(
    attachments: Attached,
    holdings: Vec<Holding>,
    pulls: Pulls,
    judging: Foresee,
) -> Impact {
    EnforcementPreview {
        holdings: Holdings(Some(holdings)),
        pulls,
        judging,
        advisory_sets: Sets,
        attachments,
    }
    .of_enforcing(DECLARED)
    .await
    .expect("every input is readable")
}

#[tokio::test]
async fn a_non_compliant_holding_is_refused_under_its_rule() {
    let impact = previewed(
        vec![holding("a", false)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", refused_by("no-critical", "a"))]),
    )
    .await;

    assert_eq!(
        (impact.judged, impact.refused, impact.refused_by_rule),
        (
            1,
            1,
            vec![RuleCount {
                rule: "no-critical".to_owned(),
                artefacts: 1
            }]
        )
    );
}

#[tokio::test]
async fn a_signature_beside_its_image_is_held_and_not_refused() {
    let impact = previewed_with(
        Attached(Some((digest("a"), digest("b")))),
        vec![holding("a", false), holding("c", false)],
        Pulls::of(&[]),
        Foresee::of(vec![
            ("a", refused_by("known-composition", "a")),
            ("c", refused_by("known-composition", "c")),
        ]),
    )
    .await;

    assert_eq!(
        (impact.judged, impact.refused, impact.served_unevaluated),
        (2, 1, 0)
    );
}

#[tokio::test]
async fn an_unevaluable_holding_is_served_unevaluated_not_refused() {
    let impact = previewed(
        vec![holding("a", false)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", unevaluable("a"))]),
    )
    .await;

    assert_eq!((impact.refused, impact.served_unevaluated), (0, 1));
}

#[tokio::test]
async fn a_compliant_holding_is_judged_and_neither_refused_nor_unevaluated() {
    let impact = previewed(
        vec![holding("a", false)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", compliant("a"))]),
    )
    .await;

    assert_eq!(
        (impact.judged, impact.refused, impact.served_unevaluated),
        (1, 0, 0)
    );
}

#[tokio::test]
async fn a_refused_holding_pulled_lately_counts_as_pulled_even_when_released() {
    let impact = previewed(
        vec![holding("a", true)],
        Pulls::of(&["a"]),
        Foresee::of(vec![("a", refused_by("no-critical", "a"))]),
    )
    .await;

    assert_eq!(
        (impact.pulled_recently, impact.released, impact.neither),
        (Some(1), 0, 0)
    );
}

#[tokio::test]
async fn a_refused_released_holding_not_pulled_lately_counts_as_released() {
    let impact = previewed(
        vec![holding("a", true)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", refused_by("no-critical", "a"))]),
    )
    .await;

    assert_eq!(
        (impact.pulled_recently, impact.released, impact.neither),
        (Some(0), 1, 0)
    );
}

#[tokio::test]
async fn a_refused_holding_neither_released_nor_pulled_lately_counts_as_neither() {
    let impact = previewed(
        vec![holding("a", false)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", refused_by("no-critical", "a"))]),
    )
    .await;

    assert_eq!(
        (impact.pulled_recently, impact.released, impact.neither),
        (Some(0), 0, 1)
    );
}

#[tokio::test]
async fn pulls_are_counted_over_the_last_seven_days() {
    let pulls = Pulls::of(&[]);
    let preview = EnforcementPreview {
        holdings: Holdings(Some(vec![holding("a", false)])),
        pulls,
        judging: Foresee::of(vec![("a", refused_by("no-critical", "a"))]),
        advisory_sets: Sets,
        attachments: Attached::default(),
    };

    preview
        .of_enforcing(DECLARED)
        .await
        .expect("every input is readable");
    let after = OffsetDateTime::now_utc();

    let since = preview.pulls.asked_since.lock().expect("unpoisoned")[0];
    assert_eq!((after - since).whole_days(), 7);
}

#[tokio::test]
async fn pulled_lately_is_unknown_when_the_pulls_cannot_be_read() {
    let impact = previewed(
        vec![holding("a", true), holding("b", false)],
        Pulls::unreadable(),
        Foresee::of(vec![
            ("a", refused_by("no-critical", "a")),
            ("b", refused_by("no-critical", "b")),
        ]),
    )
    .await;

    assert_eq!(
        (impact.pulled_recently, impact.released, impact.neither),
        (None, 1, 1)
    );
}

#[tokio::test]
async fn each_holding_is_judged_under_its_own_repository_and_the_declared_authority() {
    let judging = Foresee::of(vec![("a", compliant("a"))]);
    let preview = EnforcementPreview {
        holdings: Holdings(Some(vec![holding("a", false)])),
        pulls: Pulls::of(&[]),
        judging,
        advisory_sets: Sets,
        attachments: Attached::default(),
    };

    preview
        .of_enforcing(DECLARED)
        .await
        .expect("every input is readable");

    assert_eq!(
        preview.judging.asked.lock().expect("unpoisoned").clone(),
        vec![(
            format!("{DECLARED}/library/a"),
            AUTHORITY,
            digest("a").to_string(),
            PUSHED_AT
        )]
    );
}

#[tokio::test]
async fn the_preview_names_the_advisory_set_it_judged_under() {
    let impact = previewed(Vec::new(), Pulls::of(&[]), Foresee::default()).await;

    assert_eq!(impact.advisory_set, ADVISORY_SET);
}

#[tokio::test]
async fn the_preview_is_unavailable_when_a_holding_cannot_be_judged() {
    let preview = EnforcementPreview {
        holdings: Holdings(Some(vec![holding("a", false)])),
        pulls: Pulls::of(&[]),
        judging: Foresee::default(),
        advisory_sets: Sets,
        attachments: Attached::default(),
    };

    assert!(preview.of_enforcing(DECLARED).await.is_err());
}

#[tokio::test]
async fn the_preview_is_unavailable_when_the_holdings_cannot_be_read() {
    let preview = EnforcementPreview {
        holdings: Holdings(None),
        pulls: Pulls::of(&[]),
        judging: Foresee::default(),
        advisory_sets: Sets,
        attachments: Attached::default(),
    };

    assert!(preview.of_enforcing(DECLARED).await.is_err());
}

/// The cache a pull reads, holding the one verdict given.
struct Cached(Verdict);

impl VerdictCache for Cached {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(Some(self.0.clone()))
    }

    async fn keep(
        &self,
        kept: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        Ok(kept.clone())
    }
}

struct AnyKey;

impl VerdictKeys for AnyKey {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        Ok(key("a"))
    }
}

/// Never asked: a cached verdict decides every pull here.
#[derive(Clone)]
struct NeverJudged;

impl JudgeArtefact for NeverJudged {
    async fn judge(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        Err(JudgingError(
            "a cached verdict decides every pull here".into(),
        ))
    }
}

impl ArtefactEvaluation for NeverJudged {
    async fn lacking(&self, _: &Digest) -> Result<Option<UnevaluableReason>, JudgingError> {
        Err(JudgingError(
            "a cached verdict decides every pull here".into(),
        ))
    }
}

/// An evaluation that makes no progress.
struct NoProgress;

impl EvaluationProgress for NoProgress {
    fn next(&self, _: &Digest) -> impl Future<Output = ()> + Send + 'static {
        std::future::pending()
    }
}

/// What a pull does with an artefact so judged: refused, served unevaluated, or served.
async fn pulled(verdict: Verdict) -> (u64, u64) {
    let limits = PullLimits {
        judging: std::time::Duration::ZERO,
        evaluation: std::time::Duration::ZERO,
    };
    match PullEnforcement::new(AnyKey, Cached(verdict), NeverJudged, NoProgress, limits)
        .on_pull(DECLARED, AUTHORITY, &digest("a"), &PUSHED_AT)
        .await
    {
        PullDecision::Refuse(_)
        | PullDecision::RefuseUnjudged
        | PullDecision::RefuseCompositionNotRecorded
        | PullDecision::RefuseGivenUp(_)
        | PullDecision::RefuseUnavailable => (1, 0),
        PullDecision::ServeUnevaluated => (0, 1),
        PullDecision::Serve => (0, 0),
    }
}

/// What the preview counts for an artefact so judged: refused, served unevaluated.
async fn foreseen(verdict: Verdict) -> (u64, u64) {
    let impact = previewed(
        vec![holding("a", false)],
        Pulls::of(&[]),
        Foresee::of(vec![("a", verdict)]),
    )
    .await;
    (impact.refused, impact.served_unevaluated)
}

#[tokio::test]
async fn the_preview_refuses_exactly_what_a_pull_refuses() {
    let verdicts = || {
        vec![
            compliant("a"),
            refused_by("no-critical", "a"),
            unevaluable("a"),
        ]
    };
    let mut by_pull = Vec::new();
    for verdict in verdicts() {
        by_pull.push(pulled(verdict).await);
    }
    let mut by_preview = Vec::new();
    for verdict in verdicts() {
        by_preview.push(foreseen(verdict).await);
    }

    assert_eq!(by_preview, by_pull);
}
