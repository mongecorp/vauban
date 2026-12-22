use vauban_storage::contract::Digest;

use super::Component;
use crate::contract::{CompositionQuality, UnknownReason};

/// What an extraction found, and how much of the artefact it could account for.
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

    /// The same, holding `held_as` too unless a component it holds is that package already.
    pub fn holding_as(mut self, held_as: Option<Occurrence>) -> Self {
        if let Some(held_as) = held_as
            && !self.names(&held_as.component)
        {
            self.occurrences.push(held_as);
        }
        self
    }

    fn names(&self, component: &Component) -> bool {
        let purl = component.purl();
        self.occurrences
            .iter()
            .any(|occurrence| occurrence.component.purl() == purl)
    }
}
