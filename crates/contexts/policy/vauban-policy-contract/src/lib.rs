//! What the registry asks policy where an artefact may be refused (D-23, D-26).

mod enforcement;

pub use enforcement::{DenialReference, Enforcement, PullDecision, Refusal, RefusalKind};
