use std::collections::BTreeMap;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, PreviewUnavailable};
use vauban_registry::contract::HoldingCursor;

use super::enforcement_preview::unavailable;
use super::port::{Policies, PolicyPreviews, PreviewDraft};
use crate::domain::{AuthoredRule, InvalidPolicy};

/// Starts previewing a draft policy over everything the declared repositories hold, and reads
/// what its pages counted so far; neither the draft nor a verdict is put in force.
pub struct DraftPreview<Z, A, Q, S> {
    pub authorisation: Z,
    pub advisory_sets: A,
    pub policies: Q,
    pub previews: S,
}

/// How long a preview still being judged may go without a page kept before it reads as stalled.
pub const STALLED_AFTER: Duration = Duration::minutes(1);

/// A draft policy as previewed so far: what it is, who asked, and what its judged pages counted.
#[derive(Debug, Clone, PartialEq)]
pub struct PreviewProgress {
    pub id: Uuid,
    pub draft: String,
    pub author: String,
    pub started_at: OffsetDateTime,
    /// When it started, or when its last page was kept.
    pub progressed_at: OffsetDateTime,
    pub advisory_set: i64,
    pub counted: PreviewCount,
    /// The last holding judged; none before the first page.
    pub after: Option<HoldingCursor>,
    pub is_complete: bool,
    /// A newer draft is previewed instead: no further page is judged.
    pub is_superseded: bool,
}

impl PreviewProgress {
    /// Still being judged, yet no page has been kept for longer than [`STALLED_AFTER`] by `now`.
    pub fn is_stalled(&self, now: OffsetDateTime) -> bool {
        !self.is_complete && !self.is_superseded && now - self.progressed_at > STALLED_AFTER
    }
}

/// What a pull would do with the holdings judged so far. `pulled_recently`, `released` and
/// `neither` split `refused`, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewCount {
    pub judged: u64,
    pub refused: u64,
    pub refused_by_rule: BTreeMap<String, u64>,
    pub refused_by_repository: BTreeMap<String, u64>,
    pub served_unevaluated: u64,
    /// None once the pulls of a judged page could not be read.
    pub pulled_recently: Option<u64>,
    pub released: u64,
    pub neither: u64,
}

impl Default for PreviewCount {
    fn default() -> Self {
        Self {
            judged: 0,
            refused: 0,
            refused_by_rule: BTreeMap::new(),
            refused_by_repository: BTreeMap::new(),
            served_unevaluated: 0,
            pulled_recently: Some(0),
            released: 0,
            neither: 0,
        }
    }
}

impl PreviewCount {
    /// Adds what a page judged among the holdings of the declared `repository`.
    pub(super) fn add(&mut self, repository: &str, page: Impact) {
        self.judged += page.judged;
        self.refused += page.refused;
        for count in page.refused_by_rule {
            *self.refused_by_rule.entry(count.rule).or_default() += count.artefacts;
        }
        if page.refused > 0 {
            *self
                .refused_by_repository
                .entry(repository.to_owned())
                .or_default() += page.refused;
        }
        self.served_unevaluated += page.served_unevaluated;
        self.pulled_recently = self
            .pulled_recently
            .zip(page.pulled_recently)
            .map(|(so_far, page)| so_far + page);
        self.released += page.released;
        self.neither += page.neither;
    }
}

/// A preview as judged so far, and the draft's rules as they would be put in force.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftImpact {
    pub preview: PreviewProgress,
    pub rules: Vec<AuthoredRule>,
}

#[derive(Debug, thiserror::Error)]
pub enum DraftPreviewError {
    #[error("the caller may not set policy")]
    Refused,
    #[error(transparent)]
    Invalid(#[from] InvalidPolicy),
    #[error(transparent)]
    Unavailable(#[from] PreviewUnavailable),
}

impl<Z, A, Q, S> PreviewDraft for DraftPreview<Z, A, Q, S>
where
    Z: Authorisation,
    A: CurrentAdvisorySet,
    Q: Policies,
    S: PolicyPreviews,
{
    /// `draft` is read over the policy in force as `caller` would import it `at`.
    async fn start(
        &self,
        caller: &Caller,
        draft: &str,
        at: OffsetDateTime,
    ) -> Result<DraftImpact, DraftPreviewError> {
        if !self.may_set_policy(caller).await? {
            return Err(DraftPreviewError::Refused);
        }
        let (_, in_force) = self.policies.current().await.map_err(unavailable)?;
        let author = caller.principal().as_uuid().to_string();
        let rules = in_force.import(draft, &author, at)?.rules().to_vec();
        let preview = PreviewProgress {
            id: Uuid::now_v7(),
            draft: draft.to_owned(),
            author,
            started_at: at,
            progressed_at: at,
            advisory_set: self.advisory_sets.version().await.map_err(unavailable)?,
            counted: PreviewCount::default(),
            after: None,
            is_complete: false,
            is_superseded: false,
        };
        self.previews.start(&preview).await?;
        Ok(DraftImpact { preview, rules })
    }

    async fn read(
        &self,
        caller: &Caller,
        id: Uuid,
    ) -> Result<Option<DraftImpact>, DraftPreviewError> {
        if !self.may_set_policy(caller).await? {
            return Err(DraftPreviewError::Refused);
        }
        let Some(preview) = self.previews.find(id).await? else {
            return Ok(None);
        };
        let (_, in_force) = self.policies.current().await.map_err(unavailable)?;
        let rules = in_force
            .import(&preview.draft, &preview.author, preview.started_at)?
            .rules()
            .to_vec();
        Ok(Some(DraftImpact { preview, rules }))
    }
}

impl<Z: Authorisation, A, Q, S> DraftPreview<Z, A, Q, S> {
    async fn may_set_policy(&self, caller: &Caller) -> Result<bool, DraftPreviewError> {
        let (action, resource) = (Action::SetPolicy, Resource::install());
        if !caller.reaches(action, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
            .map_err(unavailable)?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}
