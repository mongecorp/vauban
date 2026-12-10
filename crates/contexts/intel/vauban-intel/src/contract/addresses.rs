//! Where intel answers what other contexts link to.

/// Where the advisories that affect an artefact are read.
pub fn findings_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/findings")
}
