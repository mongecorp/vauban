//! What the registry asks policy where an artefact may be refused.

mod enforcement;

pub use enforcement::{DenialReference, Enforcement, PullDecision, Refusal, RefusalKind};
