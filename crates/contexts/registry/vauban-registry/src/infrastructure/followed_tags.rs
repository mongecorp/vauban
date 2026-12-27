//! The tags of remote repositories, each followed once however many pulls ask at the same moment.

use std::sync::Arc;

use futures_util::FutureExt;
use futures_util::future::BoxFuture;

use crate::application::UpstreamTags;
use crate::application::port::{
    AuditTrail, FollowedTags, JsonDocuments, Manifests, MissingManifests, Repositories, TagUpstream,
};
use crate::domain::{Repository, TagName};
use crate::infrastructure::joined::Joined;

/// Follows each tag in a task of its own, which goes on when the pulls waiting for it leave.
pub struct JoinedTags<R, M, T, U, F, D> {
    tags: Arc<UpstreamTags<R, M, T, U, F, D>>,
    running: Joined<(String, String), ()>,
}

impl<R, M, T, U, F, D> JoinedTags<R, M, T, U, F, D> {
    pub fn new(tags: UpstreamTags<R, M, T, U, F, D>) -> Self {
        Self {
            tags: Arc::new(tags),
            running: Joined::default(),
        }
    }
}

impl<R, M, T, U, F, D> FollowedTags for JoinedTags<R, M, T, U, F, D>
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    T: AuditTrail + 'static,
    U: TagUpstream + 'static,
    F: MissingManifests + 'static,
    D: JsonDocuments + 'static,
{
    fn follow<'a>(&'a self, repository: &'a Repository, tag: &'a TagName) -> BoxFuture<'a, bool> {
        async move {
            if !self.tags.is_to_follow(repository, tag).await {
                return false;
            }
            let followed = (repository.name().to_string(), tag.to_string());
            let following = self.running.join(followed, || {
                let (tags, repository, tag) =
                    (Arc::clone(&self.tags), repository.clone(), tag.clone());
                async move { tags.follow(&repository, &tag).await }
            });
            following.await;
            true
        }
        .boxed()
    }
}
