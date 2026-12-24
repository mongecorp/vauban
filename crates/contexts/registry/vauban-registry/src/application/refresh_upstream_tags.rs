//! Where a remote OCI repository's tags point upstream, asked again once older than an interval:
//! `serve` answers from what it holds and asks, a worker asks the upstream and keeps the answer.

use std::time::Duration;

use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use super::port::{Manifests, ManifestsError, Repositories, TagUpstream, TagUpstreamError};
use super::pull_through_package::record;
use crate::domain::{Repository, RepositoryName, TagName};

/// How long a worker holds a claim on a tag before another may take it over; longer than any
/// answer of an upstream takes.
const REFRESH_LEASE: Duration = Duration::from_secs(5 * 60);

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

/// The upstreams a remote's tags are asked of, and how long an answer is trusted; never asked
/// when none.
pub struct UpstreamTagRefresh<U> {
    pub upstream: U,
    pub interval: Option<Duration>,
}

impl<U: TagUpstream> UpstreamTagRefresh<U> {
    /// Asks the upstream of `repository` where `tag` points now, unless it was asked within the
    /// interval or another worker is asking it, and keeps the answer, recording a move away from
    /// the image held. Nothing moves; an upstream that fails or limits requests is left alone
    /// until the next interval, or as long as it asks when that is longer.
    pub async fn refresh(
        &self,
        repositories: &impl Repositories,
        manifests: &impl Manifests,
        repository: &Repository,
        tag: &TagName,
    ) -> Result<(), ManifestsError> {
        let (Some(interval), Some(upstream)) = (self.interval, repository.fetches_from()) else {
            return Ok(());
        };
        if repository.rules().is_immutable {
            return Ok(());
        }
        let name = repository.name();
        let claim = manifests.claim_tag_refresh(name, tag, interval, REFRESH_LEASE);
        let Some(claimed) = claim.await? else {
            return Ok(());
        };
        let answered = self.upstream.points_to(upstream, tag).await;
        record(repositories, repository, answered.is_ok()).await;
        match answered {
            Ok(points) => {
                let is_kept = manifests.tag_checked(name, tag, points.as_ref(), claimed);
                if !is_kept.await? {
                    return Ok(());
                }
                diverged(manifests, name, tag, points.as_ref()).await
            }
            Err(TagUpstreamError::Limited { retry_after }) => {
                let wait = retry_after.unwrap_or_default().max(interval);
                let until = OffsetDateTime::now_utc() + wait;
                manifests.tag_unanswered(name, tag, until).await
            }
            Err(error) => {
                tracing::warn!(%error, repository = %name, %tag, "a remote's upstream tag could not be asked");
                let until = OffsetDateTime::now_utc() + interval;
                manifests.tag_unanswered(name, tag, until).await
            }
        }
    }
}

/// Records that the upstream moved `tag` away from the image `name` holds under it.
async fn diverged(
    manifests: &impl Manifests,
    name: &RepositoryName,
    tag: &TagName,
    points: Option<&Digest>,
) -> Result<(), ManifestsError> {
    let Some(points) = points else {
        tracing::warn!(repository = %name, %tag, "the upstream names no such tag; the image held keeps it");
        return Ok(());
    };
    let Some(held) = manifests.tagged(name, tag).await? else {
        return Ok(());
    };
    if held == *points {
        return Ok(());
    }
    tracing::warn!(cached = %held, upstream = %points, %tag, "the upstream moved a tag a remote holds");
    manifests.record_divergence(name, tag, &held, points).await
}
