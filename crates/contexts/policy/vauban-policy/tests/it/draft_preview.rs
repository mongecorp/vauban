//! What a draft policy would refuse across every declared repository, judged a page at a time as
//! a pull would be, keeping no verdict and putting no policy in force.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Caller, PrincipalId, Resource,
};
use vauban_intel::contract::{AdvisorySetUnavailable, CurrentAdvisorySet};
use vauban_policy::application::port::{
    DecideUnderDraft, JudgePreviewPage, Policies, PoliciesError, PolicyPreviews, PreviewDraft,
    RepositoryNames, RepositoryNamesError,
};
use vauban_policy::application::{
    DraftPreview, DraftPreviewError, FIRST_PREVIEW_PAGE, JudgingError, PREVIEW_PAGE, PreviewPages,
    PreviewProgress,
};
use vauban_policy::domain::{
    AuthoredRule, Decision, Denial, InheritedPolicy, Policy, Rule, Severity, UnevaluableReason,
};
use vauban_policy_contract::{JudgedUpTo, PolicyPreviewPage, PreviewUnavailable};
use vauban_registry::contract::{
    ActivityError, ArtefactActivity, Holding, HoldingCursor, HoldingsError, RepositoryHoldings,
};
use vauban_storage::contract::Digest;

use crate::attached::Attached;

const NEVER: &str = "a preview changes nothing";
const HUB: (Uuid, &str) = (Uuid::from_u128(7), "remote/hub");
const LOCAL: (Uuid, &str) = (Uuid::from_u128(8), "local");
const RETIRED: (Uuid, &str) = (Uuid::from_u128(9), "retired");
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);
const AT: OffsetDateTime = datetime!(2026-12-09 10:00 UTC);
const ADVISORY_SET: i64 = 12;
const BOB: Uuid = Uuid::from_u128(42);

fn digest(name: &str) -> Digest {
    format!("sha256:{name:0>64}").parse().expect("a digest")
}

fn holding((authority, declared): (Uuid, &str), name: &str, is_released: bool) -> Holding {
    Holding {
        digest: digest(name),
        repository: format!("{declared}/library/{name}"),
        authority,
        is_released,
        aged_from: PUSHED_AT,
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

/// What the declared repositories hold, in order of repository and digest, or a failure to read it.
struct Holdings(Option<Vec<Holding>>);

fn holdings(mut held: Vec<Holding>) -> Holdings {
    held.sort_by_key(|holding| HoldingCursor::from(holding));
    Holdings(Some(held))
}

impl RepositoryHoldings for Holdings {
    async fn held_under(&self, _: &str) -> Result<Vec<Holding>, HoldingsError> {
        unreachable!("a preview reads the holdings a page at a time")
    }

    async fn held_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let held = self
            .0
            .as_ref()
            .ok_or_else(|| HoldingsError("the holdings are down".into()))?;
        Ok(held
            .iter()
            .filter(|holding| after.is_none_or(|after| HoldingCursor::from(*holding) > *after))
            .take(limit)
            .cloned()
            .collect())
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
    asked: Mutex<Vec<(InheritedPolicy, String, Uuid)>>,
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
        draft: &InheritedPolicy,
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

/// Whether Bob may set the install's policy, or a failure to decide it.
struct Grants(Option<bool>);

impl Authorisation for Grants {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<vauban_identity_contract::Decision, AuthorisationError> {
        assert_eq!(
            (actor, action, resource),
            (
                PrincipalId::from_uuid(BOB),
                Action::SetPolicy,
                Resource::install()
            ),
            "asked whether Bob may set the install's policy"
        );
        match self.0 {
            Some(true) => Ok(vauban_identity_contract::Decision::permitted(
                actor, action, resource,
            )),
            Some(false) => Ok(vauban_identity_contract::Decision::denied(
                actor, action, resource,
            )),
            None => Err(AuthorisationError::Unavailable("grants are down".into())),
        }
    }
}

fn bob() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(BOB))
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

/// The previews kept, and the pages asked for, in order.
#[derive(Default)]
struct Kept {
    previews: Mutex<HashMap<Uuid, PreviewProgress>>,
    asked: Mutex<Vec<PolicyPreviewPage>>,
}

impl Kept {
    fn next_page(&self) -> Option<PolicyPreviewPage> {
        let mut asked = self.asked.lock().expect("unpoisoned");
        (!asked.is_empty()).then(|| asked.remove(0))
    }
}

fn judged_up_to(cursor: &HoldingCursor) -> JudgedUpTo {
    JudgedUpTo {
        repository: cursor.repository.clone(),
        digest: cursor.digest.clone(),
    }
}

impl PolicyPreviews for &Kept {
    async fn start(&self, preview: &PreviewProgress) -> Result<(), PreviewUnavailable> {
        let mut previews = self.previews.lock().expect("unpoisoned");
        for running in previews.values_mut().filter(|kept| !kept.is_complete) {
            running.is_superseded = true;
        }
        previews.insert(preview.id, preview.clone());
        self.asked
            .lock()
            .expect("unpoisoned")
            .push(PolicyPreviewPage {
                preview: preview.id,
                after: None,
            });
        Ok(())
    }

    async fn find(&self, id: Uuid) -> Result<Option<PreviewProgress>, PreviewUnavailable> {
        Ok(self.previews.lock().expect("unpoisoned").get(&id).cloned())
    }

    async fn forget_started_before(&self, _: OffsetDateTime) -> Result<(), PreviewUnavailable> {
        unreachable!("a preview forgets nothing")
    }

    async fn record(
        &self,
        from: Option<&HoldingCursor>,
        judged: &PreviewProgress,
    ) -> Result<(), PreviewUnavailable> {
        let mut previews = self.previews.lock().expect("unpoisoned");
        let kept = previews.get_mut(&judged.id).expect("a preview started");
        if kept.after.as_ref() != from || kept.is_superseded || kept.is_complete {
            return Ok(());
        }
        *kept = judged.clone();
        if !judged.is_complete {
            self.asked
                .lock()
                .expect("unpoisoned")
                .push(PolicyPreviewPage {
                    preview: judged.id,
                    after: judged.after.as_ref().map(judged_up_to),
                });
        }
        Ok(())
    }
}

fn starting(kept: &Kept) -> DraftPreview<Grants, Sets, InForce, &Kept> {
    DraftPreview {
        authorisation: Grants(Some(true)),
        advisory_sets: Sets,
        policies: InForce,
        previews: kept,
    }
}

fn pages<'a>(
    names: Declared,
    held: Holdings,
    pulls: Pulls,
    judging: &'a Decide,
    kept: &'a Kept,
) -> PreviewPages<Declared, Holdings, Pulls, &'a Decide, InForce, &'a Kept, Attached> {
    PreviewPages {
        names,
        holdings: held,
        pulls,
        judging,
        policies: InForce,
        previews: kept,
        attachments: Attached::default(),
    }
}

/// Judges each page asked for, in turn, until none is left.
async fn judge_every_page(pages: &impl JudgePreviewPage, kept: &Kept) {
    while let Some(page) = kept.next_page() {
        pages
            .judge(&page, AT)
            .await
            .expect("every input is readable");
    }
}

async fn read(kept: &Kept, id: Uuid) -> PreviewProgress {
    starting(kept)
        .read(&bob(), id)
        .await
        .expect("the preview is readable")
        .expect("a preview started")
        .preview
}

async fn previewed(held: Vec<Holding>, pulls: Pulls, judging: &Decide) -> PreviewProgress {
    previewed_with(Attached::default(), held, pulls, judging).await
}

async fn previewed_with(
    attachments: Attached,
    held: Vec<Holding>,
    pulls: Pulls,
    judging: &Decide,
) -> PreviewProgress {
    let kept = Kept::default();
    let started = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let pages = PreviewPages {
        attachments,
        ..pages(declared(), holdings(held), pulls, judging, &kept)
    };
    judge_every_page(&pages, &kept).await;
    read(&kept, started.preview.id).await
}

fn refusing_everything(names: &[String]) -> Decide {
    Decide::of(
        names
            .iter()
            .map(|name| (name.as_str(), refused_by("worst-findings")))
            .collect(),
    )
}

#[tokio::test]
async fn a_draft_s_rules_disabled_for_a_remote_repository_judge_nothing_held_below_it() {
    let exempting = |rule: &AuthoredRule| AuthoredRule {
        disabled_for: vec![HUB.1.to_owned()],
        ..rule.clone()
    };
    let draft = Policy::new(in_force().rules().iter().map(exempting).collect())
        .expect("distinct rule identifiers");
    let judging = Decide::of(vec![("a", Decision::Compliant), ("b", Decision::Compliant)]);
    let held = holdings(vec![holding(HUB, "a", false), holding(LOCAL, "b", false)]);
    let kept = Kept::default();
    starting(&kept)
        .start(&bob(), &draft.to_text(), AT)
        .await
        .expect("a readable draft");

    let pages = pages(declared(), held, Pulls(vec![]), &judging, &kept);
    judge_every_page(&pages, &kept).await;

    let asked = judging.asked.lock().expect("unpoisoned");
    let is_exempt: Vec<(&str, bool)> = asked
        .iter()
        .map(|(draft, repository, _)| {
            let authority = if repository.starts_with(HUB.1) {
                HUB.0
            } else {
                LOCAL.0
            };
            let inherited = draft.by_reached(repository, authority);
            (repository.as_str(), inherited.rules().is_empty())
        })
        .collect();
    assert_eq!(
        is_exempt,
        [("local/library/b", false), ("remote/hub/library/a", true)]
    );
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
            previewed.counted.judged,
            previewed.counted.refused,
            previewed.counted.refused_by_rule
        ),
        (3, 2, BTreeMap::from([("worst-findings".to_owned(), 2)]))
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
        previewed.counted.refused_by_repository,
        BTreeMap::from([(HUB.1.to_owned(), 1), (LOCAL.1.to_owned(), 2)])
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
        previewed.counted.refused_by_repository,
        BTreeMap::from([(HUB.1.to_owned(), 1)])
    );
}

#[tokio::test]
async fn each_holding_is_decided_under_the_draft_read_over_the_policy_in_force() {
    let judging = Decide::of(vec![("a", Decision::Compliant)]);
    previewed(vec![holding(HUB, "a", false)], Pulls(vec![]), &judging).await;

    let read = in_force()
        .import(&draft(), &BOB.to_string(), AT)
        .expect("a readable draft");
    assert_eq!(
        *judging.asked.lock().expect("unpoisoned"),
        vec![(
            InheritedPolicy::new(read, declared().0.expect("readable")),
            format!("{}/library/a", HUB.1),
            HUB.0
        )]
    );
}

#[tokio::test]
async fn what_is_attached_to_an_image_is_counted_nowhere() {
    let judging = refusing_everything(&["a".to_owned(), "c".to_owned()]);
    let (signature, judged) = (holding(HUB, "a", false), holding(HUB, "c", false));
    let attached = Attached(Some((signature.digest.clone(), judged.digest.clone())));

    let previewed =
        previewed_with(attached, vec![signature, judged], Pulls(vec![]), &judging).await;

    assert_eq!(
        (previewed.counted.judged, previewed.counted.refused),
        (1, 1)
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
            previewed.counted.refused,
            previewed.counted.served_unevaluated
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
            previewed.counted.pulled_recently,
            previewed.counted.released,
            previewed.counted.neither
        ),
        (Some(1), 1, 1)
    );
}

#[tokio::test]
async fn a_holding_under_a_repository_no_longer_declared_is_not_judged() {
    let judging = Decide::of(vec![("a", refused_by("worst-findings"))]);
    let previewed = previewed(
        vec![holding(HUB, "a", false), holding(RETIRED, "b", false)],
        Pulls(vec![]),
        &judging,
    )
    .await;

    assert_eq!(previewed.counted.judged, 1);
}

#[tokio::test]
async fn the_preview_names_the_advisory_set_it_judged_under() {
    let judging = Decide::default();
    let previewed = previewed(vec![], Pulls(vec![]), &judging).await;

    assert_eq!(previewed.advisory_set, ADVISORY_SET);
}

#[tokio::test]
async fn a_started_preview_has_counted_nothing_and_is_not_complete() {
    let kept = Kept::default();
    let started = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");

    assert_eq!(
        (started.preview.counted.judged, started.preview.is_complete),
        (0, false)
    );
}

#[tokio::test]
async fn a_started_preview_states_the_draft_s_rules_as_they_would_be_put_in_force() {
    let kept = Kept::default();
    let started = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");

    assert_eq!(
        started.rules,
        in_force()
            .import(&draft(), &BOB.to_string(), AT)
            .expect("a readable draft")
            .rules()
    );
}

/// A preview started, and the first page it asks for.
async fn started_with_its_first_page(kept: &Kept) -> (Uuid, PolicyPreviewPage) {
    let started = starting(kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let first = kept.next_page().expect("the first page asked for");
    (started.preview.id, first)
}

fn named(held: usize) -> Vec<String> {
    (0..held).map(|n| n.to_string()).collect()
}

#[tokio::test]
async fn the_first_page_judges_25_holdings_so_a_count_comes_at_once() {
    let names = named(PREVIEW_PAGE);
    let judging = refusing_everything(&names);
    let kept = Kept::default();
    let (id, first) = started_with_its_first_page(&kept).await;

    pages(
        declared(),
        holdings(names.iter().map(|name| holding(HUB, name, false)).collect()),
        Pulls(vec![]),
        &judging,
        &kept,
    )
    .judge(&first, AT)
    .await
    .expect("every input is readable");

    assert_eq!(read(&kept, id).await.counted.refused, 25);
}

#[tokio::test]
async fn later_pages_judge_a_full_page_and_the_last_completes_the_preview() {
    let names = named(FIRST_PREVIEW_PAGE + PREVIEW_PAGE + 1);
    let judging = refusing_everything(&names);
    let kept = Kept::default();
    let (id, first) = started_with_its_first_page(&kept).await;
    let pages = pages(
        declared(),
        holdings(names.iter().map(|name| holding(HUB, name, false)).collect()),
        Pulls(vec![]),
        &judging,
        &kept,
    );

    pages
        .judge(&first, AT)
        .await
        .expect("every input is readable");
    let second = kept.next_page().expect("the second page asked for");
    pages
        .judge(&second, AT)
        .await
        .expect("every input is readable");
    let after_two = read(&kept, id).await;
    judge_every_page(&pages, &kept).await;
    let after_all = read(&kept, id).await;

    assert_eq!(
        (
            after_two.counted.refused,
            after_two.is_complete,
            after_all.counted.refused,
            after_all.is_complete
        ),
        (
            (FIRST_PREVIEW_PAGE + PREVIEW_PAGE) as u64,
            false,
            names.len() as u64,
            true
        )
    );
}

#[tokio::test]
async fn a_page_delivered_again_counts_nothing_twice() {
    let judging = Decide::of(vec![("a", refused_by("worst-findings"))]);
    let kept = Kept::default();
    let started = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let pages = pages(
        declared(),
        holdings(vec![holding(HUB, "a", false)]),
        Pulls(vec![]),
        &judging,
        &kept,
    );
    let first = kept.next_page().expect("the first page asked for");

    pages
        .judge(&first, AT)
        .await
        .expect("every input is readable");
    pages
        .judge(&first, AT)
        .await
        .expect("every input is readable");

    assert_eq!(read(&kept, started.preview.id).await.counted.refused, 1);
}

#[tokio::test]
async fn a_new_draft_supersedes_the_preview_still_being_judged() {
    let judging = Decide::of(vec![("a", refused_by("worst-findings"))]);
    let kept = Kept::default();
    let earlier = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let earlier_page = kept.next_page().expect("the first page asked for");
    starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");

    pages(
        declared(),
        holdings(vec![holding(HUB, "a", false)]),
        Pulls(vec![]),
        &judging,
        &kept,
    )
    .judge(&earlier_page, AT)
    .await
    .expect("every input is readable");
    let earlier = read(&kept, earlier.preview.id).await;

    assert_eq!((earlier.is_superseded, earlier.counted.judged), (true, 0));
}

#[tokio::test]
async fn a_preview_never_started_reads_as_none() {
    let kept = Kept::default();
    let read = starting(&kept)
        .read(&bob(), Uuid::from_u128(1))
        .await
        .expect("the previews are readable");

    assert_eq!(read, None);
}

#[tokio::test]
async fn an_unreadable_draft_is_invalid_and_no_preview_starts() {
    let kept = Kept::default();
    let outcome = starting(&kept).start(&bob(), "rules: [", AT).await;

    assert!(matches!(outcome, Err(DraftPreviewError::Invalid(_))));
    assert_eq!(kept.next_page(), None);
}

async fn first_page_judged(
    names: Declared,
    held: Holdings,
    judging: &Decide,
) -> Result<(), PreviewUnavailable> {
    let kept = Kept::default();
    starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let first = kept.next_page().expect("the first page asked for");
    pages(names, held, Pulls(vec![]), judging, &kept)
        .judge(&first, AT)
        .await
}

#[tokio::test]
async fn a_page_cannot_be_judged_when_the_declared_repositories_cannot_be_read() {
    let judging = Decide::default();
    let outcome = first_page_judged(Declared(None), holdings(vec![]), &judging).await;

    assert!(outcome.is_err());
}

#[tokio::test]
async fn a_page_cannot_be_judged_when_the_holdings_cannot_be_read() {
    let judging = Decide::default();
    let outcome = first_page_judged(declared(), Holdings(None), &judging).await;

    assert!(outcome.is_err());
}

#[tokio::test]
async fn a_page_cannot_be_judged_when_a_holding_cannot_be_decided() {
    let judging = Decide::default();
    let outcome = first_page_judged(
        declared(),
        holdings(vec![holding(HUB, "a", false)]),
        &judging,
    )
    .await;

    assert!(outcome.is_err());
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_is_refused_before_the_draft_is_read() {
    let kept = Kept::default();
    let outcome = DraftPreview {
        authorisation: Grants(Some(false)),
        ..starting(&kept)
    }
    .start(&bob(), "rules: [", AT)
    .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Refused)));
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_may_not_read_a_preview() {
    let kept = Kept::default();
    let started = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    let outcome = DraftPreview {
        authorisation: Grants(Some(false)),
        ..starting(&kept)
    }
    .read(&bob(), started.preview.id)
    .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Refused)));
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_is_refused_alike_for_a_preview_never_started() {
    let kept = Kept::default();
    let outcome = DraftPreview {
        authorisation: Grants(Some(false)),
        ..starting(&kept)
    }
    .read(&bob(), Uuid::from_u128(1))
    .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Refused)));
}

#[tokio::test]
async fn a_token_that_does_not_reach_policy_is_refused_whatever_its_holder_may_do() {
    let kept = Kept::default();
    let token = Caller::scoped(
        PrincipalId::from_uuid(BOB),
        vec![(Resource::install(), Action::Read)],
    );
    let outcome = starting(&kept).start(&token, &draft(), AT).await;

    assert!(matches!(outcome, Err(DraftPreviewError::Refused)));
}

#[tokio::test]
async fn the_preview_is_unavailable_when_who_may_set_policy_cannot_be_decided() {
    let kept = Kept::default();
    let outcome = DraftPreview {
        authorisation: Grants(None),
        ..starting(&kept)
    }
    .start(&bob(), &draft(), AT)
    .await;

    assert!(matches!(outcome, Err(DraftPreviewError::Unavailable(_))));
}

/// A preview of more holdings than its first page, with that first page judged `at`.
async fn judged_first_page_at(kept: &Kept, at: OffsetDateTime) -> Uuid {
    let names = named(FIRST_PREVIEW_PAGE + 1);
    let judging = refusing_everything(&names);
    let (id, first) = started_with_its_first_page(kept).await;
    pages(
        declared(),
        holdings(names.iter().map(|name| holding(HUB, name, false)).collect()),
        Pulls(vec![]),
        &judging,
        kept,
    )
    .judge(&first, at)
    .await
    .expect("every input is readable");
    id
}

#[tokio::test]
async fn a_preview_that_has_not_advanced_for_a_minute_reads_as_stalled_with_what_it_counted() {
    let kept = Kept::default();
    let advanced_at = AT + Duration::seconds(5);
    let id = judged_first_page_at(&kept, advanced_at).await;

    let preview = read(&kept, id).await;

    assert_eq!(
        (
            preview.is_stalled(advanced_at + Duration::seconds(61)),
            preview.counted.refused
        ),
        (true, FIRST_PREVIEW_PAGE as u64)
    );
}

#[tokio::test]
async fn a_preview_that_advanced_within_the_minute_is_still_judging() {
    let kept = Kept::default();
    let advanced_at = AT + Duration::seconds(5);
    let id = judged_first_page_at(&kept, advanced_at).await;

    let preview = read(&kept, id).await;

    assert!(!preview.is_stalled(advanced_at + Duration::seconds(59)));
}

#[tokio::test]
async fn a_complete_preview_never_stalls() {
    let judging = Decide::of(vec![("a", refused_by("worst-findings"))]);
    let preview = previewed(vec![holding(HUB, "a", false)], Pulls(vec![]), &judging).await;

    assert!(!preview.is_stalled(AT + Duration::days(1)));
}

#[tokio::test]
async fn a_superseded_preview_is_not_stalled() {
    let kept = Kept::default();
    let earlier = starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");
    starting(&kept)
        .start(&bob(), &draft(), AT)
        .await
        .expect("a readable draft");

    let earlier = read(&kept, earlier.preview.id).await;

    assert!(!earlier.is_stalled(AT + Duration::days(1)));
}

#[tokio::test]
async fn a_preview_whose_next_page_keeps_failing_reads_as_stalled_once_a_minute_passes() {
    let kept = Kept::default();
    let advanced_at = AT + Duration::seconds(5);
    let id = judged_first_page_at(&kept, advanced_at).await;
    let next = kept.next_page().expect("the second page asked for");
    let judging = Decide::default();
    let failing = pages(declared(), Holdings(None), Pulls(vec![]), &judging, &kept);

    let first_attempt = failing
        .judge(&next, advanced_at + Duration::seconds(10))
        .await;
    let last_attempt = failing
        .judge(&next, advanced_at + Duration::seconds(70))
        .await;
    let preview = read(&kept, id).await;

    assert_eq!(
        (
            first_attempt.is_err(),
            last_attempt.is_err(),
            preview.is_stalled(advanced_at + Duration::seconds(71)),
            preview.counted.refused
        ),
        (true, true, true, FIRST_PREVIEW_PAGE as u64)
    );
}
