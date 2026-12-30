//! The domain service that turns an image's layers into its composition.

use vauban_storage::contract::Digest;

use super::{
    Component, Composition, Distribution, LARGEST_COMPOSITION, Occurrence, PackageDatabases,
    Reading, apk, dpkg, rpm,
};
use crate::application::port::{
    ExtractComposition, ExtractionError, LayerTraversal, RpmSqlite, TraversalError,
};
use crate::contract::{CompositionQuality, Limit, UnknownReason};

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
        let databases = match self.traversal.traverse(layers).await {
            Ok(databases) => databases,
            Err(error) => return refused(error, layers).map(Composition::unknown),
        };
        Ok(compose(&databases, &self.sqlite, layers))
    }

    async fn extract_java_archive(&self, archive: &Digest) -> Result<Composition, ExtractionError> {
        let layers = std::slice::from_ref(archive);
        match self.traversal.read_java_archive(archive).await {
            Ok(databases) => Ok(compose(&databases, &self.sqlite, layers)),
            Err(error) => refused(error, layers).map(Composition::unknown),
        }
    }

    async fn extract_npm_tarball(&self, tarball: &Digest) -> Result<Composition, ExtractionError> {
        let layers = std::slice::from_ref(tarball);
        match self.traversal.read_npm_tarball(tarball).await {
            Ok(databases) => Ok(compose(&databases, &self.sqlite, layers)),
            Err(error) => refused(error, layers).map(Composition::unknown),
        }
    }

    async fn extract_crate(&self, packed: &Digest) -> Result<Composition, ExtractionError> {
        let layers = std::slice::from_ref(packed);
        let databases = match self.traversal.read_crate(packed).await {
            Ok(databases) => databases,
            Err(error) => return refused(error, layers).map(Composition::unknown),
        };
        let unreadable = databases
            .readings()
            .find_map(|(_, manifest)| unreadable_database(manifest));
        Ok(match unreadable {
            Some(reason) => Composition::unknown(reason),
            None => compose(&databases, &self.sqlite, layers),
        })
    }
}

/// A traversal the layers refused is a composition; one the store failed is retried.
fn refused(error: TraversalError, layers: &[Digest]) -> Result<UnknownReason, ExtractionError> {
    let digest = |index: usize| layers[index].to_string();
    match error {
        TraversalError::LimitCrossed { layer, limit } => Ok(UnknownReason::LimitCrossed {
            layer: digest(layer),
            limit,
        }),
        TraversalError::EscapesRoot { layer, path } => Ok(UnknownReason::EscapesRoot {
            layer: digest(layer),
            path,
        }),
        TraversalError::UnreadableLayer { layer, source } => Ok(UnknownReason::UnreadableLayer {
            layer: digest(layer),
            detail: source.to_string(),
        }),
        failure => Err(ExtractionError(failure)),
    }
}

fn compose(
    databases: &PackageDatabases,
    sqlite: &impl RpmSqlite,
    layers: &[Digest],
) -> Composition {
    if let Some(path) = rpm::unsupported(databases) {
        return Composition::unknown(UnknownReason::UnsupportedDatabase { path });
    }
    let readings: Vec<Reading> = [
        dpkg::read(databases),
        apk::read(databases),
        rpm::read(databases, sqlite),
    ]
    .into_iter()
    .flatten()
    .collect();
    if readings.is_empty() && databases.readings().next().is_none() {
        return Composition::unknown(UnknownReason::NoPackageDatabase);
    }
    if let Some(layer) = layer_past_the_largest_composition(databases, &readings) {
        return Composition::unknown(UnknownReason::LimitCrossed {
            layer: layers[layer].to_string(),
            limit: Limit::CompositionBytes,
        });
    }
    let distribution = databases
        .os_release()
        .and_then(Distribution::from_os_release);
    let mut occurrences = Vec::new();
    let mut reasons = Vec::new();
    if let Some(reason) = readings.iter().find_map(unreadable_database) {
        return Composition::unknown(reason);
    }
    let from_databases = readings.into_iter().map(|reading| (None, reading));
    let from_files = databases
        .readings()
        .map(|(layer, reading)| (Some(layer), reading.clone()));
    for (file_layer, reading) in from_databases.chain(from_files) {
        reasons.extend(reading.unreadable);
        occurrences.extend(reading.packages.into_iter().map(|(path, package)| {
            let layer = file_layer
                .or_else(|| databases.layer_of(&path))
                .expect("a package is read from a file a layer wrote");
            Occurrence {
                component: Component::of(package, distribution.as_ref()),
                layer: layers[layer].clone(),
                path,
            }
        }));
    }
    let quality = match reasons.is_empty() {
        true => CompositionQuality::Complete,
        false => CompositionQuality::Partial { reasons },
    };
    Composition {
        quality,
        occurrences,
    }
}

/// The layer of the database whose reading makes the composition too large.
fn layer_past_the_largest_composition(
    databases: &PackageDatabases,
    readings: &[Reading],
) -> Option<usize> {
    let mut bytes = databases.reading_bytes();
    let crossing = readings.iter().find(|reading| {
        bytes += reading.bytes();
        bytes > LARGEST_COMPOSITION
    })?;
    let path = crossing.paths().next()?;
    databases.layer_of(path)
}

/// A database with no readable record at all is not evidence of an empty image.
fn unreadable_database(reading: &Reading) -> Option<UnknownReason> {
    let first = reading.unreadable.first()?;
    if !reading.packages.is_empty() {
        return None;
    }
    let details: Vec<&str> = reading
        .unreadable
        .iter()
        .map(|reason| reason.detail.as_str())
        .collect();
    Some(UnknownReason::UnreadableDatabase {
        path: first.path.clone(),
        detail: details.join("; "),
    })
}
