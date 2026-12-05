use std::future::Future;
use std::io;

use vauban_storage::contract::Digest;

use crate::domain::{Composition, Limit, PackageDatabases};

/// Reads an image's composition from its layers, in order (VFR-7, VADR-014).
pub trait ExtractComposition: Send + Sync {
    fn extract(
        &self,
        layers: &[Digest],
    ) -> impl Future<Output = Result<Composition, ExtractionError>> + Send;
}

/// The layers could not be read at all: the extraction is retried, never recorded.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct ExtractionError(pub TraversalError);

/// Reads `rpmdb.sqlite`'s header blobs, in package order; SQLite needs a file to open.
pub trait RpmSqlite: Send + Sync {
    fn header_blobs(
        &self,
        database: &[u8],
        write_ahead_log: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, String>;
}

/// Reads an image's layers, in order, down to the package databases they leave (SAD §8.3 T1).
pub trait LayerTraversal: Send + Sync {
    fn traverse(
        &self,
        layers: &[Digest],
    ) -> impl Future<Output = Result<PackageDatabases, TraversalError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum TraversalError {
    #[error("layer {layer}: the {limit} limit was crossed")]
    LimitCrossed { layer: usize, limit: Limit },
    #[error("layer {layer}: the entry {path} escapes the root")]
    EscapesRoot { layer: usize, path: String },
    #[error("layer {layer} is unreadable: {source}")]
    UnreadableLayer {
        layer: usize,
        #[source]
        source: io::Error,
    },
    #[error("the layer {digest} is not in the durable store")]
    MissingLayer { digest: Digest },
    #[error("the durable store is unavailable: {0}")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the traversal was interrupted")]
    Interrupted,
}
