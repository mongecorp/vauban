use std::collections::BTreeMap;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy_contract::{PolicyPreviewPage, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, Holding, HoldingCursor, RepositoryHoldings};

use super::enforcement_preview::{attached_among, unavailable};
use super::held_rejudging::cursor_at;
use super::impact_tally::Tally;
use super::port::{
    DecideUnderDraft, HeldAttachments, JudgePreviewPage, Policies, PolicyPreviews, RepositoryNames,
};
use super::{PreviewCount, PreviewProgress};
use crate::domain::{Decision, InheritedPolicy};

/// How many holdings a page of a preview judges, each input read once for them all.
pub const PREVIEW_PAGE: usize = 500;

/// How many holdings the first page of a preview judges.
pub const FIRST_PREVIEW_PAGE: usize = 25;

/// Judges a draft's preview a page at a time, as a pull would judge each holding, keeping no
/// verdict.
pub struct PreviewPages<N, H, P, J, Q, S, B> {
    pub names: N,
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub policies: Q,
    pub previews: S,
    pub attachments: B,
}

impl<N, H, P, J, Q, S, B> JudgePreviewPage for PreviewPages<N, H, P, J, Q, S, B>
where
    N: RepositoryNames,
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    Q: Policies,
    S: PolicyPreviews,
    B: HeldAttachments,
{
    async fn judge(
        &self,
        page: &PolicyPreviewPage,
        now: OffsetDateTime,
    ) -> Result<(), PreviewUnavailable> {
        let from = page.after.as_ref().map(cursor_at);
        let Some(preview) = self.previews.find(page.preview).await? else {
            return Ok(());
        };
        if preview.is_complete || preview.is_superseded || preview.after != from {
            return Ok(());
        }
        let page_size = if from.is_none() {
            FIRST_PREVIEW_PAGE
        } else {
            PREVIEW_PAGE
        };
        let held = self
            .holdings
            .held_after(from.as_ref(), page_size)
            .await
            .map_err(unavailable)?;
        let judged = PreviewProgress {
            counted: self.counted(&preview, &held, now).await?,
            after: held.last().map(HoldingCursor::from).or(from.clone()),
            is_complete: held.len() < page_size,
            progressed_at: now,
            ..preview
        };
        self.previews.record(from.as_ref(), &judged).await
    }
}

impl<N, H, P, J, Q, S, B> PreviewPages<N, H, P, J, Q, S, B>
where
    N: RepositoryNames,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    Q: Policies,
    S: Send + Sync,
    H: Send + Sync,
    B: HeldAttachments,
{
    /// What the preview counted, with `held` judged under its draft; neither a holding under a
    /// repository no longer declared nor what is attached to an image is judged.
    async fn counted(
        &self,
        preview: &PreviewProgress,
        held: &[Holding],
        now: OffsetDateTime,
    ) -> Result<PreviewCount, PreviewUnavailable> {
        let (_, in_force) = self.policies.current().await.map_err(unavailable)?;
        let draft = in_force
            .import(&preview.draft, &preview.author, preview.started_at)
            .map_err(unavailable)?;
        let names: BTreeMap<Uuid, String> = self
            .names
            .declared()
            .await
            .map_err(unavailable)?
            .into_iter()
            .collect();
        let attached = attached_among(&self.attachments, held).await?;
        let declared: Vec<Holding> = held
            .iter()
            .zip(attached)
            .filter(|(holding, is_attached)| !is_attached && names.contains_key(&holding.authority))
            .map(|(holding, _)| holding.clone())
            .collect();
        let draft = InheritedPolicy::new(draft, names.clone());
        let decisions = self
            .judging
            .decide_among(&draft, &declared, now)
            .await
            .map_err(unavailable)?;
        let mut counted = preview.counted.clone();
        for (authority, decided) in by_authority(&declared, decisions) {
            let mut tally = Tally::default();
            for (holding, decision) in decided {
                tally.count(holding, decision);
            }
            let page = tally.impact(preview.advisory_set, &self.pulls, now).await;
            counted.add(&names[&authority], page);
        }
        Ok(counted)
    }
}

/// What each repository holds of `held`, with what a pull would decide of it.
fn by_authority(
    held: &[Holding],
    decisions: Vec<Decision>,
) -> BTreeMap<Uuid, Vec<(&Holding, Decision)>> {
    let mut by_authority = BTreeMap::<Uuid, Vec<_>>::new();
    for (holding, decision) in held.iter().zip(decisions) {
        by_authority
            .entry(holding.authority)
            .or_default()
            .push((holding, decision));
    }
    by_authority
}
