use vauban_storage::contract::Digest;

use super::Component;
use crate::contract::{CompositionQuality, UnknownReason};

/// What an extraction found, and how much of the artefact it could account for (VADR-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composition {
    pub quality: CompositionQuality,
    pub occurrences: Vec<Occurrence>,
}

/// A component found at a path, in the layer that wrote the database it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    pub component: Component,
    pub path: String,
    pub layer: Digest,
}

impl Composition {
    pub fn unknown(reason: UnknownReason) -> Self {
        Self {
            quality: CompositionQuality::Unknown { reason },
            occurrences: Vec::new(),
        }
    }
}
