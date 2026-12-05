use vauban_storage::contract::Digest;

use super::Component;

/// What an extraction found, and how much of the image it could account for (VADR-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composition {
    pub quality: Quality,
    pub occurrences: Vec<Occurrence>,
}

/// `Complete` is a claim; `Partial` and `Unknown` say why the claim cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Quality {
    Complete,
    Partial { reasons: Vec<String> },
    Unknown { reason: String },
}

/// A component found at a path, in the layer that wrote the database it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    pub component: Component,
    pub path: String,
    pub layer: Digest,
}

impl Composition {
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self {
            quality: Quality::Unknown {
                reason: reason.into(),
            },
            occurrences: Vec::new(),
        }
    }
}
