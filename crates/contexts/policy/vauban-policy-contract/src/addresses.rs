//! Where policy answers what other contexts link to.

/// Where the policy in force is read, and a draft of the next one saved.
pub const POLICY: &str = "/api/policy";

/// Where the rules a repository inherits from the policy in force are read.
pub const INHERITED_RULES: &str = "/api/policy/repositories";

pub fn inherited_rules_of(repository: &str) -> String {
    format!("{INHERITED_RULES}/{repository}")
}

/// Where an artefact's verdict in each repository the caller may read is read.
pub fn verdicts_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/verdicts")
}

/// Where the waivers covering an artefact's findings in each repository the caller may read are
/// read.
pub fn waivers_of(digest: &str) -> String {
    format!("/api/artefacts/{digest}/waivers")
}
