//! The outbox handler after which a remote's stale npm package document is read again, behind the
//! pull-through's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::PackagePullThrough;
use crate::application::port::{
    PackageUpstream, PackageVersions, Repositories, UpstreamPackuments,
};
use crate::contract::UpstreamPackumentStale;
use crate::domain::RepositoryName;

pub struct UpstreamPackumentStaleHandler<R, V, U, K> {
    repositories: R,
    versions: V,
    pull_through: PackagePullThrough<U, K>,
}

impl<R, V, U, K> UpstreamPackumentStaleHandler<R, V, U, K> {
    pub fn new(repositories: R, versions: V, pull_through: PackagePullThrough<U, K>) -> Self {
        Self {
            repositories,
            versions,
            pull_through,
        }
    }
}

impl<R, V, U, K> Handler for UpstreamPackumentStaleHandler<R, V, U, K>
where
    R: Repositories,
    V: PackageVersions,
    U: PackageUpstream,
    K: UpstreamPackuments,
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let stale = UpstreamPackumentStale::deserialize(payload).map_err(|error| {
                Failure::new(format!(
                    "not a registry.upstream_packument_stale event: {error}"
                ))
            })?;
            let name: RepositoryName = stale
                .repository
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
            self.pull_through
                .refresh(
                    &self.repositories,
                    &self.versions,
                    &repository,
                    &stale.package,
                )
                .await
                .map_err(|failed| Failure::new(failed.to_string()))
        })
    }
}
