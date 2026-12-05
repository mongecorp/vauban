//! The domain service that turns an image's layers into its composition (DDD: Extractor).

use vauban_storage::contract::Digest;

use super::{
    Component, Composition, Distribution, Occurrence, PackageDatabases, Quality, Reading, apk,
    dpkg, rpm,
};
use crate::application::port::{
    ExtractComposition, ExtractionError, LayerTraversal, RpmSqlite, TraversalError,
};

pub struct Extractor<T, S> {
    traversal: T,
    sqlite: S,
}

impl<T, S> Extractor<T, S> {
    pub fn new(traversal: T, sqlite: S) -> Self {
        Self { traversal, sqlite }
    }
}

impl<T: LayerTraversal, S: RpmSqlite> ExtractComposition for Extractor<T, S> {
    async fn extract(&self, layers: &[Digest]) -> Result<Composition, ExtractionError> {
        match self.traversal.traverse(layers).await {
            Ok(databases) => Ok(compose(&databases, &self.sqlite, layers)),
            Err(
                refusal @ (TraversalError::LimitCrossed { .. }
                | TraversalError::EscapesRoot { .. }
                | TraversalError::UnreadableLayer { .. }),
            ) => Ok(Composition::unknown(refusal.to_string())),
            Err(failure) => Err(ExtractionError(failure)),
        }
    }
}

fn compose(
    databases: &PackageDatabases,
    sqlite: &impl RpmSqlite,
    layers: &[Digest],
) -> Composition {
    if let Some(reason) = rpm::unsupported(databases) {
        return Composition::unknown(reason);
    }
    let readings: Vec<Reading> = [
        dpkg::read(databases),
        apk::read(databases),
        rpm::read(databases, sqlite),
    ]
    .into_iter()
    .flatten()
    .collect();
    if readings.is_empty() {
        return Composition::unknown("no package database found");
    }
    let distribution = databases
        .os_release()
        .and_then(Distribution::from_os_release);
    let mut occurrences = Vec::new();
    let mut reasons = Vec::new();
    for reading in readings {
        if reading.packages.is_empty() && !reading.unreadable.is_empty() {
            return Composition::unknown(format!(
                "no readable record: {}",
                reading.unreadable.join("; ")
            ));
        }
        reasons.extend(reading.unreadable);
        occurrences.extend(reading.packages.into_iter().map(|(path, package)| {
            let layer = databases
                .layer_of(&path)
                .expect("a package is read from a database file a layer wrote");
            Occurrence {
                component: Component::of(package, distribution.as_ref()),
                layer: layers[layer].clone(),
                path,
            }
        }));
    }
    let quality = match reasons.is_empty() {
        true => Quality::Complete,
        false => Quality::Partial { reasons },
    };
    Composition {
        quality,
        occurrences,
    }
}
