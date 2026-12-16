use std::collections::BTreeMap;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy_contract::{PolicyPreviewPage, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, Holding, HoldingCursor, RepositoryHoldings};

use super::enforcement_preview::unavailable;
use super::held_rejudging::cursor_at;
use super::impact_tally::Tally;
use super::port::{DecideUnderDraft, JudgePreviewPage, Policies, PolicyPreviews, RepositoryNames};
use super::{PreviewCount, PreviewProgress};
use crate::domain::Decision;

/// How many holdings a page of a preview judges, each input read once for them all.
pub const PREVIEW_PAGE: usize = 500;

/// How many holdings the first page of a preview judges.
pub const FIRST_PREVIEW_PAGE: usize = 25;

/// Judges a draft's preview a page at a time, as a pull would judge each holding, keeping no
/// verdict.
pub struct PreviewPages<N, H, P, J, Q, S> {
    pub names: N,
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub policies: Q,
    pub previews: S,
}

impl<N, H, P, J, Q, S> JudgePreviewPage for PreviewPages<N, H, P, J, Q, S>
where
    N: RepositoryNames,
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    Q: Policies,
    S: PolicyPreviews,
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

impl<N, H, P, J, Q, S> PreviewPages<N, H, P, J, Q, S>
where
    N: RepositoryNames,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    Q: Policies,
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
