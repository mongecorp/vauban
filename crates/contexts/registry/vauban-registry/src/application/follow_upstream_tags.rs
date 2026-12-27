//! A remote OCI repository's tags, brought where their upstream has them before a pull is answered,
//! once the upstream was last asked longer ago than an interval.

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use time::OffsetDateTime;
use tokio::time::timeout;
use vauban_storage::contract::Digest;

use super::port::{
    AuditTrail, FollowedTag, JsonDocuments, Manifests, ManifestsError, MissingManifests,
    Repositories, TagUpstream, TagUpstreamError,
};
use super::promoted_images::IndexDocument;
use super::pull_through_package::record;
use super::tag_refreshes::{TagRefreshOutcome, TagRefreshes};
use crate::domain::{LARGEST_MANIFEST, ListedManifest, Repository, RepositoryName, TagName};

/// How long a pull waits for the upstream to say where a tag points, before the image held is
/// served instead; what the tag moves onto is waited for however long it downloads.
const LONGEST_ANSWER: Duration = Duration::from_secs(5);

/// The tags of remote repositories, the upstreams they follow, and how long an answer is trusted.
pub struct UpstreamTags<R, M, T, U, F, D> {
    pub repositories: R,
    pub manifests: M,
    pub trail: T,
    pub upstream: U,
    pub interval: Duration,
    pub fetches: F,
    pub documents: D,
    pub refreshes: Arc<TagRefreshes>,
}

/// What a tag needs before a pull of it is answered.
enum Due {
    /// Its upstream is asked where it points.
    Asking,
    /// Its upstream said it points elsewhere, and it has not moved there yet.
    Moving(Digest),
}

impl FollowedTag {
    fn due(&self, interval: Duration, now: OffsetDateTime) -> Option<Due> {
        if self.retry_after.is_some_and(|until| until > now) {
            return None;
        }
        if self.checked_at + interval < now {
            return Some(Due::Asking);
        }
        let elsewhere = self.upstream.clone().filter(|points| *points != self.held);
        elsewhere.map(Due::Moving)
    }
}

impl<R, M, T, U, F, D> UpstreamTags<R, M, T, U, F, D>
where
    R: Repositories,
    M: Manifests,
    T: AuditTrail,
    U: TagUpstream,
    F: MissingManifests,
    D: JsonDocuments,
{
    /// Whether the upstream of `repository` is to be asked where `tag` points, or `tag` to be moved
    /// where it said; never for a repository that is not a remote, nor an immutable one.
    pub async fn is_to_follow(&self, repository: &Repository, tag: &TagName) -> bool {
        if repository.fetches_from().is_none() || repository.are_tags_immutable() {
            return false;
        }
        match self.manifests.followed_tag(repository.name(), tag).await {
            Ok(followed) => followed
                .and_then(|followed| followed.due(self.interval, OffsetDateTime::now_utc()))
                .is_some(),
            Err(error) => {
                tracing::error!(%error, repository = %repository.name(), %tag, "what a remote knows of a tag cannot be read; the image held is served");
                false
            }
        }
    }

    /// Asks the upstream of `repository` where `tag` points, if that is due, and moves it there once
    /// the image is held. When the upstream does not answer or does not give the image, the tag
    /// stays, and the upstream is left alone for the interval, or as long as it asks when longer.
    pub async fn follow(&self, repository: &Repository, tag: &TagName) {
        match self.followed(repository, tag).await {
            Ok(Some(outcome)) => self.refreshes.count(outcome),
            Ok(None) => {}
            Err(error) => {
                tracing::error!(%error, repository = %repository.name(), %tag, "a remote's tag could not be followed; the image held is served");
            }
        }
    }

    /// How following `tag` ended; none when nothing was due.
    async fn followed(
        &self,
        repository: &Repository,
        tag: &TagName,
    ) -> Result<Option<TagRefreshOutcome>, ManifestsError> {
        let name = repository.name();
        let Some(followed) = self.manifests.followed_tag(name, tag).await? else {
            return Ok(None);
        };
        let held = &followed.held;
        let points = match followed.due(self.interval, OffsetDateTime::now_utc()) {
            None => return Ok(None),
            Some(Due::Moving(points)) => points,
            Some(Due::Asking) => match self.asked(repository, tag, held).await? {
                Ok(points) => points,
                Err(ended) => return Ok(Some(ended)),
            },
        };
        if points == *held {
            return Ok(Some(TagRefreshOutcome::Unchanged));
        }
        tracing::info!(repository = %name, %tag, %held, upstream = %points, "the upstream moved a tag a remote holds");
        self.manifests
            .record_divergence(name, tag, held, &points)
            .await?;
        self.moved(repository, tag, held, &points).await.map(Some)
    }

    /// Where the upstream says `tag` points, or how asking it ended when it names nothing.
    async fn asked(
        &self,
        repository: &Repository,
        tag: &TagName,
        held: &Digest,
    ) -> Result<Result<Digest, TagRefreshOutcome>, ManifestsError> {
        let name = repository.name();
        let Some(upstream) = repository.fetches_from() else {
            return Ok(Err(TagRefreshOutcome::Unchanged));
        };
        let answered = timeout(LONGEST_ANSWER, self.upstream.points_to(upstream, tag))
            .await
            .unwrap_or_else(|_| {
                Err(TagUpstreamError::Failed(
                    format!("no answer within {} s", LONGEST_ANSWER.as_secs()).into(),
                ))
            });
        record(&self.repositories, repository, answered.is_ok()).await;
        match answered {
            Ok(points) => {
                self.manifests
                    .tag_checked(name, tag, points.as_ref())
                    .await?;
                Ok(points.ok_or_else(|| {
                    tracing::warn!(repository = %name, %tag, %held, "the upstream names no such tag; the image held is served");
                    TagRefreshOutcome::Gone
                }))
            }
            Err(TagUpstreamError::Limited { retry_after }) => {
                let wait = retry_after.unwrap_or_default().max(self.interval);
                let asked_again_at = self.left_alone(name, tag, wait).await?;
                tracing::warn!(repository = %name, %tag, %held, %asked_again_at, "the upstream limits requests and did not say where a tag points; the image held is served from the cache");
                Ok(Err(TagRefreshOutcome::Limited))
            }
            Err(error) => {
                let asked_again_at = self.left_alone(name, tag, self.interval).await?;
                tracing::warn!(%error, repository = %name, %tag, %held, %asked_again_at, "the upstream did not say where a tag points; the image held is served from the cache");
                Ok(Err(TagRefreshOutcome::Failed))
            }
        }
    }

    /// Leaves the upstream of `tag` alone for `wait`; until when.
    async fn left_alone(
        &self,
        name: &RepositoryName,
        tag: &TagName,
        wait: Duration,
    ) -> Result<OffsetDateTime, ManifestsError> {
        let until = OffsetDateTime::now_utc() + wait;
        self.manifests.tag_unanswered(name, tag, until).await?;
        Ok(until)
    }

    /// Moves `tag` from the image held onto the one its upstream now names, once fetched; for an
    /// index, with the images it lists for each platform `repository` held under the index before.
    async fn moved(
        &self,
        repository: &Repository,
        tag: &TagName,
        held: &Digest,
        points: &Digest,
    ) -> Result<TagRefreshOutcome, ManifestsError> {
        let name = repository.name();
        let is_held = self
            .are_fetched(name, tag, std::slice::from_ref(points))
            .await
            && {
                let listed = self.listed_for_platforms_held(name, held, points).await?;
                self.are_fetched(name, tag, &listed).await
            };
        if !is_held {
            let asked_again_at = self.left_alone(name, tag, self.interval).await?;
            tracing::warn!(repository = %name, %tag, %held, upstream = %points, %asked_again_at, "the upstream did not give the image it moved a tag to; the image held is served from the cache");
            return Ok(TagRefreshOutcome::Failed);
        }
        if !self.manifests.move_tag(name, tag, held, points).await? {
            return Ok(TagRefreshOutcome::Unchanged);
        }
        self.trail
            .tag_followed_upstream(repository, tag, points)
            .await;
        Ok(TagRefreshOutcome::Moved)
    }

    /// Whether `images` are all held in `name`, fetched together, however long they download.
    async fn are_fetched(&self, name: &RepositoryName, tag: &TagName, images: &[Digest]) -> bool {
        let fetches = join_all(images.iter().map(|image| self.fetches.fetch(name, image)));
        let mut are_fetched = true;
        for (image, fetched) in images.iter().zip(fetches.await) {
            if let Err(error) = fetched {
                tracing::warn!(%error, repository = %name, %tag, %image, "an image an upstream tag names could not be fetched");
                are_fetched = false;
            }
        }
        are_fetched
    }

    /// The images the index `points` lists for each platform held under the index `held`; none
    /// where either is no index or cannot be read, each then being fetched on its own pull.
    async fn listed_for_platforms_held(
        &self,
        name: &RepositoryName,
        held: &Digest,
        points: &Digest,
    ) -> Result<Vec<Digest>, ManifestsError> {
        let (listed, listed_before) = (self.listed(points).await, self.listed(held).await);
        let mut wanted = Vec::new();
        for before in listed_before {
            if self.manifests.kept(name, &before.digest).await?.is_none() {
                continue;
            }
            for now in listed
                .iter()
                .filter(|now| is_for_the_same_platform(now, &before))
            {
                if !wanted.contains(&now.digest) {
                    wanted.push(now.digest.clone());
                }
            }
        }
        Ok(wanted)
    }

    /// The images the index under `digest` lists, its attestations left out; empty for what is no
    /// index or cannot be read.
    async fn listed(&self, digest: &Digest) -> Vec<ListedManifest> {
        let bytes = match self.documents.read(digest, LARGEST_MANIFEST).await {
            Ok(bytes) => bytes.unwrap_or_default(),
            Err(error) => {
                tracing::warn!(%error, image = %digest, "an image an upstream tag names could not be read");
                return Vec::new();
            }
        };
        let Ok(index) = serde_json::from_slice::<IndexDocument>(&bytes) else {
            return Vec::new();
        };
        let entries = index.manifests.iter();
        entries
            .filter(|entry| !entry.is_marked_as_attestation())
            .filter_map(|entry| entry.listed().ok())
            .collect()
    }
}

fn is_for_the_same_platform(now: &ListedManifest, before: &ListedManifest) -> bool {
    match (&now.platform, &before.platform) {
        (Some(now), Some(before)) => now.is_the_same_as(before),
        (None, None) => true,
        _ => false,
    }
}
