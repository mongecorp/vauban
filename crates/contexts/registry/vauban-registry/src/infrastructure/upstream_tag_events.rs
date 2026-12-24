//! The outbox handler after which a remote's upstream is asked where a stale tag points, behind
//! the tag refresh's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::UpstreamTagRefresh;
use crate::application::port::{Manifests, Repositories, TagUpstream};
use crate::contract::UpstreamTagStale;
use crate::domain::{RepositoryName, TagName};

pub struct UpstreamTagStaleHandler<R, M, U> {
    repositories: R,
    manifests: M,
    refresh: UpstreamTagRefresh<U>,
}

impl<R, M, U> UpstreamTagStaleHandler<R, M, U> {
    pub fn new(repositories: R, manifests: M, refresh: UpstreamTagRefresh<U>) -> Self {
        Self {
            repositories,
            manifests,
            refresh,
        }
    }
}

impl<R, M, U> Handler for UpstreamTagStaleHandler<R, M, U>
where
    R: Repositories,
    M: Manifests,
    U: TagUpstream,
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let stale = UpstreamTagStale::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a registry.upstream_tag_stale event: {error}"))
            })?;
            let name: RepositoryName = stale
                .repository
                .parse()
                .map_err(|error| Failure::new(format!("{error}")))?;
            let tag: TagName = stale
                .tag
                .parse()
                .map_err(|error| Failure::new(format!("{error}")))?;
            let repository = self
                .repositories
                .find(&name)
                .await
                .map_err(|error| Failure::new(error.to_string()))?;
            let Some(repository) = repository else {
                return Ok(());
            };
            self.refresh
                .refresh(&self.repositories, &self.manifests, &repository, &tag)
                .await
                .map_err(|failed| Failure::new(failed.to_string()))
        })
    }
}
