//! What a context composition depends on may ask of it: which artefacts have a composition
//! recorded, and which of those are undetermined.

mod recorded;
mod undetermined;

pub use recorded::RecordedCompositions;
pub use undetermined::{ReadModelError, UndeterminedCompositions};
