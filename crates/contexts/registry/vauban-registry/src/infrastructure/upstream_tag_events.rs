//! The outbox handler after which a remote's upstream is asked where a stale tag points, behind
//! the tag refresh's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::VerdictStates;

use crate::application::UpstreamTagRefresh;
use crate::application::port::{
    AuditTrail, JsonDocuments, Manifests, MissingManifests, Repositories, TagUpstream,
};
use crate::contract::UpstreamTagStale;
use crate::domain::{RepositoryName, TagName};

pub struct UpstreamTagStaleHandler<R, M, T, U, F, V, D> {
    repositories: R,
    manifests: M,
    trail: T,
    refresh: UpstreamTagRefresh<U, F, V, D>,
}

impl<R, M, T, U, F, V, D> UpstreamTagStaleHandler<R, M, T, U, F, V, D> {
    pub fn new(
        repositories: R,
        manifests: M,
        trail: T,
        refresh: UpstreamTagRefresh<U, F, V, D>,
    ) -> Self {
        Self {
            repositories,
            manifests,
            trail,
            refresh,
        }
    }
}

impl<R, M, T, U, F, V, D> Handler for UpstreamTagStaleHandler<R, M, T, U, F, V, D>
where
    R: Repositories,
    M: Manifests,
    T: AuditTrail,
    U: TagUpstream,
    F: MissingManifests,
    V: VerdictStates,
    D: JsonDocuments,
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
                .refresh(
                    &self.repositories,
                    &self.manifests,
                    &self.trail,
                    &repository,
                    &tag,
                )
                .await
                .map_err(|failed| Failure::new(failed.to_string()))
        })
    }
}
