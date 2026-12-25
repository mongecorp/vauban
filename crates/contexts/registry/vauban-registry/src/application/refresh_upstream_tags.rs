//! Where a remote OCI repository's tags point upstream, asked again once older than an interval:
//! `serve` answers from what it holds and asks, a worker asks the upstream and moves the tag after it.

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use time::OffsetDateTime;
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates};
use vauban_storage::contract::Digest;

use super::port::{
    AuditTrail, JsonDocuments, Manifests, ManifestsError, MissingManifests, Repositories,
    TagUpstream, TagUpstreamError,
};
use super::promoted_images::IndexDocument;
use super::pull_through_package::record;
use super::tag_refreshes::{TagRefreshOutcome, TagRefreshes};
use crate::domain::{LARGEST_MANIFEST, ListedManifest, Repository, RepositoryName, TagName};

/// How long a worker holds a claim on a tag before another may take it over; longer than any
/// answer of an upstream takes.
const REFRESH_LEASE: Duration = Duration::from_secs(5 * 60);

/// How long a worker waits for an image a tag moves onto, so that a slow one holds up no other
/// delivery; its fetch goes on, and the next interval finds it held.
const LONGEST_FETCH: Duration = Duration::from_secs(10);

/// Asks a worker to ask the upstream of `repository` where the tag `reference` points, once per
/// `interval`; never by digest, for a repository that is not a remote, nor an immutable one, nor
/// with no interval. Failing to ask never fails the pull.
pub async fn ask_tag_refresh(
    manifests: &impl Manifests,
    repository: &Repository,
    reference: &str,
    interval: Option<Duration>,
) {
    let (Some(interval), Some(_)) = (interval, repository.fetches_from()) else {
        return;
    };
    let Ok(tag) = reference.parse::<TagName>() else {
        return;
    };
    if repository.rules().is_immutable {
        return;
    }
    if let Err(error) = manifests
        .ask_tag_refresh(repository.name(), &tag, interval)
        .await
    {
        tracing::warn!(%error, "a refresh of a remote's upstream tag could not be asked");
    }
}

/// The upstreams a remote's tags are asked of, how long an answer is trusted, never asked when
/// none, and where the image a tag moves onto is fetched, read and its verdict read.
pub struct UpstreamTagRefresh<U, F, V, D> {
    pub upstream: U,
    pub interval: Option<Duration>,
    pub fetches: F,
    pub verdicts: V,
    pub documents: D,
    pub refreshes: Arc<TagRefreshes>,
}

impl<U, F, V, D> UpstreamTagRefresh<U, F, V, D>
where
    U: TagUpstream,
    F: MissingManifests,
    V: VerdictStates,
    D: JsonDocuments,
{
    /// Asks the upstream of `repository` where `tag` points now, unless it was asked within the
    /// interval or another worker is asking it, and keeps the answer. A tag the upstream moved
    /// follows it once a verdict is kept for the image it now names, refused or not; until then it
    /// stays, and the next interval looks again. An upstream that fails or limits requests is left
    /// alone until the next interval, or as long as it asks when that is longer.
    pub async fn refresh(
        &self,
        repositories: &impl Repositories,
        manifests: &impl Manifests,
        trail: &impl AuditTrail,
        repository: &Repository,
        tag: &TagName,
    ) -> Result<(), ManifestsError> {
        let asked = self.asked(repositories, manifests, trail, repository, tag);
        if let Some(outcome) = asked.await? {
            self.refreshes.count(outcome);
        }
        Ok(())
    }

    /// How asking the upstream where `tag` points now ended; none when it was not asked.
    async fn asked(
        &self,
        repositories: &impl Repositories,
        manifests: &impl Manifests,
        trail: &impl AuditTrail,
        repository: &Repository,
        tag: &TagName,
    ) -> Result<Option<TagRefreshOutcome>, ManifestsError> {
        let (Some(interval), Some(upstream)) = (self.interval, repository.fetches_from()) else {
            return Ok(None);
        };
        if repository.rules().is_immutable {
            return Ok(None);
        }
        let name = repository.name();
        let claim = manifests.claim_tag_refresh(name, tag, interval, REFRESH_LEASE);
        let Some(claimed) = claim.await? else {
            return Ok(None);
        };
        let answered = self.upstream.points_to(upstream, tag).await;
        record(repositories, repository, answered.is_ok()).await;
        let points = match answered {
            Ok(points) => points,
            Err(TagUpstreamError::Limited { retry_after }) => {
                tracing::warn!(repository = %name, %tag, ?retry_after, "a remote's upstream limits requests; its tag is asked again later");
                let wait = retry_after.unwrap_or_default().max(interval);
                let until = OffsetDateTime::now_utc() + wait;
                manifests.tag_unanswered(name, tag, until).await?;
                return Ok(Some(TagRefreshOutcome::Limited));
            }
            Err(error) => {
                tracing::warn!(%error, repository = %name, %tag, "a remote's upstream tag could not be asked");
                let until = OffsetDateTime::now_utc() + interval;
                manifests.tag_unanswered(name, tag, until).await?;
                return Ok(Some(TagRefreshOutcome::Failed));
            }
        };
        let is_kept = manifests.tag_checked(name, tag, points.as_ref(), claimed);
        if !is_kept.await? {
            return Ok(Some(TagRefreshOutcome::Unchanged));
        }
        let Some(points) = points else {
            tracing::warn!(repository = %name, %tag, "the upstream names no such tag; the image held keeps it");
            return Ok(Some(TagRefreshOutcome::Gone));
        };
        let Some(held) = manifests.tagged(name, tag).await? else {
            return Ok(Some(TagRefreshOutcome::Unchanged));
        };
        if held == points {
            return Ok(Some(TagRefreshOutcome::Unchanged));
        }
        tracing::warn!(cached = %held, upstream = %points, %tag, "the upstream moved a tag a remote holds");
        manifests
            .record_divergence(name, tag, &held, &points)
            .await?;
        let followed = self.follow(manifests, trail, repository, tag, (&held, &points));
        followed.await.map(Some)
    }

    /// Moves `tag` from the image held onto the one its upstream now names, once fetched and
    /// judging has finished with it; for an index, with the image it lists for each platform
    /// `repository` held under the index before, fetched first.
    async fn follow(
        &self,
        manifests: &impl Manifests,
        trail: &impl AuditTrail,
        repository: &Repository,
        tag: &TagName,
        (held, points): (&Digest, &Digest),
    ) -> Result<TagRefreshOutcome, ManifestsError> {
        let name = repository.name();
        if !self
            .are_fetched(name, tag, std::slice::from_ref(points))
            .await
        {
            return Ok(TagRefreshOutcome::Waiting);
        }
        let Some(awaited) = self.awaited(manifests, name, held, points).await? else {
            return Ok(TagRefreshOutcome::Waiting);
        };
        let listed: Vec<Digest> = awaited
            .iter()
            .filter(|image| *image != points)
            .cloned()
            .collect();
        if !self.are_fetched(name, tag, &listed).await {
            return Ok(TagRefreshOutcome::Waiting);
        }
        if !self.are_judged(repository, &awaited).await {
            tracing::info!(repository = %name, %tag, image = %points, "what an upstream tag names is not all judged yet; the tag stays");
            return Ok(TagRefreshOutcome::Waiting);
        }
        if !manifests.move_tag(name, tag, held, points).await? {
            return Ok(TagRefreshOutcome::Unchanged);
        }
        trail.tag_followed_upstream(repository, tag, points).await;
        Ok(TagRefreshOutcome::Moved)
    }

    /// Whether `images` are all held in `name`, fetched together within [`LONGEST_FETCH`]; those
    /// still coming are looked at again the next interval.
    async fn are_fetched(&self, name: &RepositoryName, tag: &TagName, images: &[Digest]) -> bool {
        let fetches = join_all(images.iter().map(|image| self.fetches.fetch(name, image)));
        let Ok(fetched) = tokio::time::timeout(LONGEST_FETCH, fetches).await else {
            tracing::info!(repository = %name, %tag, "images an upstream tag names are still being fetched; the tag stays");
            return false;
        };
        let mut are_fetched = true;
        for (image, fetched) in images.iter().zip(fetched) {
            if let Err(error) = fetched {
                tracing::warn!(%error, repository = %name, %tag, image = %image, "an image an upstream tag names could not be fetched; the tag stays");
                are_fetched = false;
            }
        }
        are_fetched
    }

    /// What must be judged before the tag moves from `held` onto `points`: `points` itself, or for
    /// an index the image it lists for each platform held under `held`; none when unreadable.
    async fn awaited(
        &self,
        manifests: &impl Manifests,
        name: &RepositoryName,
        held: &Digest,
        points: &Digest,
    ) -> Result<Option<Vec<Digest>>, ManifestsError> {
        let Some(listed) = self.listed(points).await else {
            return Ok(None);
        };
        if listed.is_empty() {
            return Ok(Some(vec![points.clone()]));
        }
        let Some(listed_before) = self.listed(held).await else {
            return Ok(None);
        };
        let mut awaited = Vec::new();
        for before in listed_before {
            if manifests.kept(name, &before.digest).await?.is_none() {
                continue;
            }
            for now in listed
                .iter()
                .filter(|now| is_for_the_same_platform(now, &before))
            {
                if !awaited.contains(&now.digest) {
                    awaited.push(now.digest.clone());
                }
            }
        }
        Ok(Some(awaited))
    }

    /// The images the index under `digest` lists, its attestations left out; empty
    /// for what is no index, none when it cannot be read.
    async fn listed(&self, digest: &Digest) -> Option<Vec<ListedManifest>> {
        let read = self.documents.read(digest, LARGEST_MANIFEST).await;
        let bytes = match read {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Some(Vec::new()),
            Err(error) => {
                tracing::warn!(%error, image = %digest, "an image an upstream tag names could not be read");
                return None;
            }
        };
        let Ok(index) = serde_json::from_slice::<IndexDocument>(&bytes) else {
            return Some(Vec::new());
        };
        let entries = index.manifests.iter();
        let listed = entries
            .filter(|entry| !entry.is_marked_as_attestation())
            .filter_map(|entry| entry.listed().ok());
        Some(listed.collect())
    }

    /// Whether judging has finished with each of `images` in `repository`, whatever it found.
    async fn are_judged(&self, repository: &Repository, images: &[Digest]) -> bool {
        let held: Vec<HeldArtefact> = images
            .iter()
            .map(|image| HeldArtefact {
                repository: repository.name().to_string(),
                authority: repository.authority().as_uuid(),
                digest: image.to_string(),
            })
            .collect();
        match self.verdicts.of(&held).await {
            Ok(states) => states.iter().all(|state| {
                matches!(
                    state,
                    VerdictState::Compliant
                        | VerdictState::NonCompliant
                        | VerdictState::Unevaluable
                )
            }),
            Err(error) => {
                tracing::warn!(%error, "the verdicts of what an upstream tag names could not be read");
                false
            }
        }
    }
}

fn is_for_the_same_platform(now: &ListedManifest, before: &ListedManifest) -> bool {
    match (&now.platform, &before.platform) {
        (Some(now), Some(before)) => now.is_the_same_as(before),
        (None, None) => true,
        _ => false,
    }
}
