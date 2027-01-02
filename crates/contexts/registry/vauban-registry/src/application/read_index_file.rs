//! What a remote Cargo repository reads from its upstream's index, and keeps.

use std::time::Duration;

use bytes::Bytes;
use vauban_ecosystem::contract::CrateName;
use vauban_identity_contract::Caller;

use super::PullThroughFailed;
use super::port::{
    CrateUpstream, IndexFile, IndexFiles, IndexRead, PackageUpstreamError, Repositories,
    RepositoryAccess,
};
use super::pull_through_package::record;
use super::read_package_versions::{PackageReadingUnavailable, readable, unavailable};
use crate::domain::{Repository, RepositoryName, Upstream};

/// How long a read waits for an upstream while an index file is kept that can be served instead.
const LONGEST_READ_AGAIN: Duration = Duration::from_secs(5);

/// Reads the index files a remote Cargo repository keeps, as far as a caller may read them.
pub struct IndexReading<R, G, U, K> {
    pub repositories: R,
    pub access: G,
    pub upstream: U,
    pub index_files: K,
    /// How long a kept index file is served before its upstream is asked for it again.
    pub fresh_for: Duration,
}

impl<R, G, U, K> IndexReading<R, G, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    U: CrateUpstream,
    K: IndexFiles,
{
    /// The index file of `crate_name` in `repository`, as its upstream wrote it: no older than
    /// `fresh_for`, unless its upstream does not answer. None alike for a crate its upstream does
    /// not know, a repository nobody declared and one the caller may not read.
    pub async fn index_file(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        crate_name: &CrateName,
    ) -> Result<Option<Bytes>, PackageReadingUnavailable> {
        let Some(repository) =
            readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(None);
        };
        self.index_file_in(&repository, crate_name).await
    }

    /// The same, in a `repository` the caller may read.
    pub(super) async fn index_file_in(
        &self,
        repository: &Repository,
        crate_name: &CrateName,
    ) -> Result<Option<Bytes>, PackageReadingUnavailable> {
        let kept = self
            .index_files
            .kept(repository.name(), crate_name)
            .await
            .map_err(unavailable)?;
        let file = match (kept, repository.fetches_from()) {
            (Some(kept), Some(upstream)) => {
                self.brought_up_to_date(repository, upstream, crate_name, kept)
                    .await?
            }
            (None, Some(upstream)) => {
                let Some(read) = self.read(repository, upstream, crate_name).await? else {
                    return Ok(None);
                };
                read
            }
            (kept, None) => return Ok(kept.map(|kept| kept.content)),
        };
        Ok(Some(file.content))
    }

    async fn read(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        crate_name: &CrateName,
    ) -> Result<Option<IndexFile>, PackageReadingUnavailable> {
        let read = self.upstream.index_file(upstream, crate_name, None).await;
        record(&self.repositories, repository, read.is_ok()).await;
        let IndexRead::Read(file) = read.map_err(PullThroughFailed::from)? else {
            return Ok(None);
        };
        self.keep(repository, crate_name, &file).await?;
        Ok(Some(file))
    }

    /// `kept`, or what its upstream has instead once `kept` is no longer fresh; `kept` still when
    /// another read is asking, or when the upstream fails, knows the crate no more or takes too long.
    async fn brought_up_to_date(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        crate_name: &CrateName,
        kept: IndexFile,
    ) -> Result<IndexFile, PackageReadingUnavailable> {
        let is_due = self
            .index_files
            .claim_read(repository.name(), crate_name, self.fresh_for)
            .await
            .map_err(unavailable)?;
        if !is_due {
            return Ok(kept);
        }
        let held = kept.entity_tag.as_deref();
        let asked = self.upstream.index_file(upstream, crate_name, held);
        let read = tokio::time::timeout(LONGEST_READ_AGAIN, asked)
            .await
            .unwrap_or_else(|elapsed| Err(PackageUpstreamError::Unreachable(Box::new(elapsed))));
        record(&self.repositories, repository, read.is_ok()).await;
        match read {
            Ok(IndexRead::Read(file)) => {
                self.keep(repository, crate_name, &file).await?;
                Ok(file)
            }
            Ok(IndexRead::Unchanged | IndexRead::Unknown) => Ok(kept),
            Err(error) => {
                tracing::warn!(%error, repository = %repository.name(), crate_name = crate_name.as_str(), "a remote's index file could not be read again");
                Ok(kept)
            }
        }
    }

    async fn keep(
        &self,
        repository: &Repository,
        crate_name: &CrateName,
        file: &IndexFile,
    ) -> Result<(), PackageReadingUnavailable> {
        self.index_files
            .keep(repository.name(), crate_name, file)
            .await
            .map_err(unavailable)
    }
}
