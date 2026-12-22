use std::time::Duration;

use futures_util::future::join_all;
use tokio::time::{Instant, timeout_at};
use vauban_storage::contract::Digest;

use super::port::{MissingManifests, NotFetched, PromotedImages, PromotedImagesError};
use crate::domain::{
    ListedManifest, PromotedImage, RepositoryName, Unjudgeable, UnjudgeableReason,
};

/// The images an artefact is decided by, once those its remote repository does not hold are
/// fetched: an index among them tells what it lists in turn once it is.
pub struct FetchedImages<I, F> {
    pub listed: I,
    pub missing: F,
    /// How long a promotion waits for them, while they go on being fetched.
    pub patience: Duration,
}

impl<I: PromotedImages, F: MissingManifests> PromotedImages for FetchedImages<I, F> {
    async fn images_of(
        &self,
        source: &RepositoryName,
        digest: &Digest,
    ) -> Result<Vec<PromotedImage>, PromotedImagesError> {
        let patience_ends = Instant::now() + self.patience;
        loop {
            let missing = match self.listed.images_of(source, digest).await {
                Err(PromotedImagesError::Unjudgeable(why)) if !why.missing.is_empty() => {
                    why.missing
                }
                listed => return listed,
            };
            self.fetch_all(source, missing, patience_ends).await?;
        }
    }
}

impl<I, F: MissingManifests> FetchedImages<I, F> {
    async fn fetch_all(
        &self,
        source: &RepositoryName,
        missing: Vec<ListedManifest>,
        patience_ends: Instant,
    ) -> Result<(), PromotedImagesError> {
        let fetches: Vec<_> = missing
            .iter()
            .map(|manifest| self.missing.fetch(source, &manifest.digest))
            .collect();
        let Ok(fetched) = timeout_at(patience_ends, join_all(fetches)).await else {
            return Err(refused(UnjudgeableReason::BeingFetched, missing));
        };
        for (failure, reason) in FAILURES {
            let failed: Vec<_> = missing
                .iter()
                .zip(&fetched)
                .filter(|(_, fetched)| **fetched == Err(failure))
                .map(|(manifest, _)| manifest.clone())
                .collect();
            if !failed.is_empty() {
                return Err(refused(reason, failed));
            }
        }
        Ok(())
    }
}

/// What a failed fetch refuses a promotion for, what trying again cannot change first.
const FAILURES: [(NotFetched, UnjudgeableReason); 3] = [
    (
        NotFetched::NoUpstream,
        UnjudgeableReason::ListsWhatIsNotHeld,
    ),
    (NotFetched::NotGiven, UnjudgeableReason::CouldNotBeFetched),
    (
        NotFetched::TooManyWaiting,
        UnjudgeableReason::TooManyFetchesWaiting,
    ),
];

fn refused(reason: UnjudgeableReason, missing: Vec<ListedManifest>) -> PromotedImagesError {
    PromotedImagesError::Unjudgeable(Box::new(Unjudgeable {
        reason,
        listed: None,
        missing,
    }))
}
