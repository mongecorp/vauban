//! Layers streamed from the durable store into the archive reader, one at a time and in order.

use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::runtime::Handle;
use tokio_util::io::SyncIoBridge;
use vauban_storage::contract::{BlobStore, Digest};

use super::layer_archive::Traversal;
use crate::application::port::{LayerTraversal, TraversalError};
use crate::contract::Limit;
use crate::domain::{LanguageManifest, PackageDatabases, TraversalLimits};

pub struct StoredLayerTraversal<S> {
    store: Arc<S>,
    limits: TraversalLimits,
}

impl<S> StoredLayerTraversal<S> {
    pub fn new(store: Arc<S>, limits: TraversalLimits) -> Self {
        Self { store, limits }
    }
}

impl<S: BlobStore + 'static> LayerTraversal for StoredLayerTraversal<S> {
    async fn traverse(&self, layers: &[Digest]) -> Result<PackageDatabases, TraversalError> {
        let traversal = Traversal::new(self.limits.clone());
        self.traverse_with(traversal, layers).await
    }

    async fn read_npm_tarball(&self, tarball: &Digest) -> Result<PackageDatabases, TraversalError> {
        let traversal = Traversal::of_npm_tarball(self.limits.clone());
        self.traverse_with(traversal, std::slice::from_ref(tarball))
            .await
    }

    async fn read_crate(&self, packed: &Digest) -> Result<PackageDatabases, TraversalError> {
        let traversal = Traversal::of_crate(self.limits.clone());
        self.traverse_with(traversal, std::slice::from_ref(packed))
            .await
    }

    async fn read_java_archive(
        &self,
        archive: &Digest,
    ) -> Result<PackageDatabases, TraversalError> {
        let limit = self.limits.java_archive_bytes();
        let blob = self
            .store
            .get(archive)
            .await
            .map_err(|error| TraversalError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| TraversalError::MissingLayer {
                digest: archive.clone(),
            })?;
        if blob.size > limit {
            return Err(TraversalError::LimitCrossed {
                layer: 0,
                limit: Limit::PackageDatabaseBytes,
            });
        }
        let mut contents = Vec::with_capacity(usize::try_from(blob.size).unwrap_or_default());
        blob.content
            .take(limit)
            .read_to_end(&mut contents)
            .await
            .map_err(|source| TraversalError::UnreadableLayer { layer: 0, source })?;
        let path = archive.to_string();
        tokio::task::spawn_blocking(move || java_archive_databases(path, &contents, limit))
            .await
            .map_err(|_| TraversalError::Interrupted)?
    }
}

impl<S: BlobStore + 'static> StoredLayerTraversal<S> {
    async fn traverse_with(
        &self,
        traversal: Traversal,
        layers: &[Digest],
    ) -> Result<PackageDatabases, TraversalError> {
        let store = Arc::clone(&self.store);
        let layers = layers.to_vec();
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || traverse_blocking(&handle, &*store, &layers, traversal))
            .await
            .map_err(|_| TraversalError::Interrupted)?
    }
}

/// The deployed jar read as the one file of its own layer.
fn java_archive_databases(
    path: String,
    contents: &[u8],
    limit: u64,
) -> Result<PackageDatabases, TraversalError> {
    let manifest = LanguageManifest::JavaArchive;
    if !manifest.opens(contents) {
        return Err(TraversalError::UnreadableLayer {
            layer: 0,
            source: std::io::Error::other("not a readable jar"),
        });
    }
    let reading = manifest.read(&path, contents, limit);
    if reading.is_larger_than_a_composition() {
        return Err(TraversalError::LimitCrossed {
            layer: 0,
            limit: Limit::CompositionBytes,
        });
    }
    let mut databases = PackageDatabases::default();
    databases.record_reading(0, path, reading);
    Ok(databases)
}

fn traverse_blocking(
    handle: &Handle,
    store: &impl BlobStore,
    layers: &[Digest],
    mut traversal: Traversal,
) -> Result<PackageDatabases, TraversalError> {
    for (index, digest) in layers.iter().enumerate() {
        let blob = handle
            .block_on(store.get(digest))
            .map_err(|error| TraversalError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| TraversalError::MissingLayer {
                digest: digest.clone(),
            })?;
        traversal.apply(
            index,
            SyncIoBridge::new_with_handle(blob.content, handle.clone()),
        )?;
    }
    Ok(traversal.finish())
}
