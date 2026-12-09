/// Where the rules a repository inherits from the policy in force are read.
pub const INHERITED_RULES: &str = "/api/policy/repositories";

pub fn inherited_rules_of(repository: &str) -> String {
    format!("{INHERITED_RULES}/{repository}")
}
