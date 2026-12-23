//! Where provenance answers what other contexts link to.

/// Where the provenances attached to an artefact are read, and whether they verify.
pub fn provenance_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/provenance")
}

/// Where the signatures attached to an artefact are read, and whether each verifies.
pub fn signatures_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/signatures")
}
