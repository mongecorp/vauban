//! A signer trusted as any version tag of one workflow, which signs under another identity for
//! each version it releases.

use serde::{Deserialize, Serialize};

use super::Signer;

/// What stands in an identity between a workflow and the tag it ran for.
const AT_TAG: &str = "@refs/tags/";

/// One workflow, by its whole address without a ref, and the issuer that vouches for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWorkflow {
    pub workflow: String,
    pub issuer: String,
}

impl TrustedWorkflow {
    /// Whether `signer` is this workflow run for a version tag, `v1.4.0` or `1.4.0`.
    pub fn is_signing_as(&self, signer: &Signer) -> bool {
        self.issuer == signer.issuer
            && signer
                .identity
                .strip_prefix(self.workflow.as_str())
                .and_then(|run_for| run_for.strip_prefix(AT_TAG))
                .is_some_and(is_version)
    }

    /// Whether the workflow is an address, and one naming no ref of its own.
    pub(super) fn is_an_address_without_a_ref(&self) -> bool {
        self.workflow
            .strip_prefix("https://")
            .is_some_and(|address| !address.is_empty() && !address.contains('@'))
    }
}

fn is_version(tag: &str) -> bool {
    let numbers: Vec<&str> = tag.strip_prefix('v').unwrap_or(tag).split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: &str = "https://github.com/acme/app/.github/workflows/release.yml";
    const GITHUB: &str = "https://token.actions.githubusercontent.com";

    fn is_trusted_vouched_by(identity: &str, issuer: &str) -> bool {
        let trusted = TrustedWorkflow {
            workflow: RELEASE.to_owned(),
            issuer: GITHUB.to_owned(),
        };
        trusted.is_signing_as(&Signer {
            identity: identity.to_owned(),
            issuer: issuer.to_owned(),
        })
    }

    fn is_trusted(identity: &str) -> bool {
        is_trusted_vouched_by(identity, GITHUB)
    }

    fn is_trusted_for(reference: &str) -> bool {
        is_trusted(&format!("{RELEASE}@{reference}"))
    }

    #[test]
    fn trusts_no_branch_of_the_workflow_even_one_named_as_a_version() {
        assert!(!is_trusted_for("refs/heads/main") && !is_trusted_for("refs/heads/v1.4.0"));
    }

    #[test]
    fn trusts_no_tag_that_is_not_a_version() {
        for tag in [
            "",
            "v",
            "latest",
            "v1",
            "v1.4",
            "v1.4.",
            "v1..0",
            "v1.4.0.1",
            "vv1.4.0",
            "V1.4.0",
            "v1.4.0-rc.1",
            "v1.4.0+build",
            "v1.4.x",
            "v1.-4.0",
            "v1.4.0 ",
            "v1.4.0\n",
            "v１.4.0",
            "release/v1.4.0",
            "v1.4.0/evil",
            "v1.4.0@refs/heads/main",
        ] {
            assert!(!is_trusted_for(&format!("refs/tags/{tag}")), "{tag:?}");
        }
    }

    #[test]
    fn trusts_no_workflow_whose_address_goes_on() {
        assert!(!is_trusted(&format!("{RELEASE}.evil@refs/tags/v1.4.0")));
    }

    #[test]
    fn trusts_no_other_workflow_of_the_repository() {
        assert!(!is_trusted(
            "https://github.com/acme/app/.github/workflows/build.yml@refs/tags/v1.4.0"
        ));
    }

    #[test]
    fn trusts_no_repository_whose_name_starts_the_same_or_differs_by_case() {
        for repository in ["acme/app-evil", "acme/ap", "Acme/app", "evil/acme/app"] {
            let identity = format!(
                "https://github.com/{repository}/.github/workflows/release.yml@refs/tags/v1.4.0"
            );
            assert!(!is_trusted(&identity), "{repository}");
        }
    }

    #[test]
    fn trusts_no_identity_that_only_ends_with_the_workflow() {
        assert!(!is_trusted(&format!(
            "https://evil.example/{RELEASE}@refs/tags/v1.4.0"
        )));
    }

    #[test]
    fn trusts_the_workflow_itself_without_a_ref_no_more_than_a_branch() {
        assert!(!is_trusted(RELEASE));
    }

    #[test]
    fn trusts_no_run_vouched_for_by_another_issuer() {
        let run = format!("{RELEASE}@refs/tags/v1.4.0");

        assert!(!is_trusted_vouched_by(&run, "https://accounts.google.com"));
    }

    #[test]
    fn trusts_the_workflow_run_for_any_version_tag() {
        for tag in ["v1.4.0", "1.4.0", "v0.0.1", "v10.20.300"] {
            assert!(is_trusted_for(&format!("refs/tags/{tag}")), "{tag}");
        }
    }
}
