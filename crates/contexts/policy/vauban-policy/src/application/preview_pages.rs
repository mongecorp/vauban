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
use crate::domain::Decision;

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
    /// What the preview counted, with `held` judged under its draft; a holding under a repository
    /// no longer declared is not judged.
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
        let declared: Vec<Holding> = held
            .iter()
            .filter(|holding| names.contains_key(&holding.authority))
            .cloned()
            .collect();
        let decisions = self
            .judging
            .decide_among(&draft, &declared, now)
            .await
            .map_err(unavailable)?;
        let attached = attached_among(&self.attachments, &declared).await?;
        let mut counted = preview.counted.clone();
        for (authority, decided) in by_authority(&declared, decisions, attached) {
            let mut tally = Tally::default();
            for (holding, decision) in decided {
                match decision {
                    Some(decision) => tally.count(holding, decision),
                    None => tally.count_attached(),
                }
            }
            let page = tally.impact(preview.advisory_set, &self.pulls, now).await;
            counted.add(&names[&authority], page);
        }
        Ok(counted)
    }
}

/// What each repository holds of `held`, with what a pull would decide of it; none decided of an
/// attachment.
fn by_authority(
    held: &[Holding],
    decisions: Vec<Decision>,
    attached: Vec<bool>,
) -> BTreeMap<Uuid, Vec<(&Holding, Option<Decision>)>> {
    let mut by_authority = BTreeMap::<Uuid, Vec<_>>::new();
    for ((holding, decision), is_attached) in held.iter().zip(decisions).zip(attached) {
        by_authority
            .entry(holding.authority)
            .or_default()
            .push((holding, (!is_attached).then_some(decision)));
    }
    by_authority
}
