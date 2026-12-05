//! Layers streamed from the durable store into the archive reader, one at a time and in order.

use std::sync::Arc;

use tokio::runtime::Handle;
use tokio_util::io::SyncIoBridge;
use vauban_storage::contract::{BlobStore, Digest};

use super::layer_archive::Traversal;
use crate::application::port::{LayerTraversal, TraversalError};
use crate::domain::{PackageDatabases, TraversalLimits};

pub struct StoredLayerTraversal<S> {
    store: Arc<S>,
    limits: TraversalLimits,
}

impl<S> StoredLayerTraversal<S> {
    pub fn new(store: S, limits: TraversalLimits) -> Self {
        Self {
            store: Arc::new(store),
            limits,
        }
    }
}

impl<S: BlobStore + 'static> LayerTraversal for StoredLayerTraversal<S> {
    async fn traverse(&self, layers: &[Digest]) -> Result<PackageDatabases, TraversalError> {
        let store = Arc::clone(&self.store);
        let limits = self.limits.clone();
        let layers = layers.to_vec();
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || traverse_blocking(&handle, &*store, &layers, limits))
            .await
            .map_err(|_| TraversalError::Interrupted)?
    }
}

fn traverse_blocking(
    handle: &Handle,
    store: &impl BlobStore,
    layers: &[Digest],
    limits: TraversalLimits,
) -> Result<PackageDatabases, TraversalError> {
    let mut traversal = Traversal::new(limits);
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
