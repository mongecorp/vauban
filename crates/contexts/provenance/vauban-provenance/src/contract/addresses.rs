//! Where provenance answers what other contexts link to.

/// Where the signatures attached to an artefact are read, and whether each verifies.
pub fn signatures_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/signatures")
}
