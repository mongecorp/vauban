//! Where composition answers what other contexts link to.

/// Where what an artefact is made of is read.
pub fn composition_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/composition")
}
