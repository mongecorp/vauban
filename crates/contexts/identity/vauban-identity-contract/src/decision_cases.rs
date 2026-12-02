//! The differential decision suite's case table (SAD §4.6.3, V8): one set of grants and the
//! decision each check must reach, run against every authorisation adapter alike.

use crate::{Action, Outcome};

/// Who asks, by role in the table; each adapter's test maps them to principals of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseActor {
    /// A developer who reads and writes the staging repository.
    Developer,
    /// Continuous integration: publishes to releases, and nothing more.
    Pipeline,
    /// The platform lead: promotes, waives and sets policy on releases.
    Lead,
    /// Administers the install, and holds no repository permission by it.
    InstallAdministrator,
    /// Once read staging; that grant has been revoked.
    Departed,
    /// Holds nothing at all.
    Stranger,
    /// No credential.
    Anonymous,
    /// Vauban itself, on its own schedule: retention's expiries.
    System,
}

/// What is asked about, by role in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseResource {
    Staging,
    Releases,
    /// Readable without a credential.
    Public,
    Install,
    /// The developer itself: what its own credentials, its second factors, bind to.
    DeveloperPrincipal,
}

/// A grant the table starts from.
pub type CaseGrant = (CaseActor, Action, CaseResource);

pub const GRANTS: &[CaseGrant] = &[
    (CaseActor::Developer, Action::Read, CaseResource::Staging),
    (CaseActor::Developer, Action::Write, CaseResource::Staging),
    (CaseActor::Pipeline, Action::Write, CaseResource::Releases),
    (CaseActor::Lead, Action::Read, CaseResource::Releases),
    (CaseActor::Lead, Action::Promote, CaseResource::Releases),
    (CaseActor::Lead, Action::Waive, CaseResource::Releases),
    (CaseActor::Lead, Action::SetPolicy, CaseResource::Releases),
    (
        CaseActor::InstallAdministrator,
        Action::Administer,
        CaseResource::Install,
    ),
    (CaseActor::Departed, Action::Read, CaseResource::Staging),
    (CaseActor::Anonymous, Action::Read, CaseResource::Public),
];

/// Grants taken back after [`GRANTS`] are given.
pub const REVOKED: &[CaseGrant] = &[(CaseActor::Departed, Action::Read, CaseResource::Staging)];

#[derive(Debug, Clone, Copy)]
pub struct DecisionCase {
    pub name: &'static str,
    pub actor: CaseActor,
    pub action: Action,
    pub resource: CaseResource,
    pub expected: Outcome,
}

const fn case(
    name: &'static str,
    actor: CaseActor,
    action: Action,
    resource: CaseResource,
    expected: Outcome,
) -> DecisionCase {
    DecisionCase {
        name,
        actor,
        action,
        resource,
        expected,
    }
}

use Action::{Administer, Promote, Read, SetPolicy, Waive, Write};
use CaseActor::{
    Anonymous, Departed, Developer, InstallAdministrator, Lead, Pipeline, Stranger, System,
};
use CaseResource::{DeveloperPrincipal, Install, Public, Releases, Staging};
use Outcome::{Denied, Permitted};

pub const CASES: &[DecisionCase] = &[
    case(
        "a grant permits its action",
        Developer,
        Read,
        Staging,
        Permitted,
    ),
    case(
        "a second grant permits its own action",
        Developer,
        Write,
        Staging,
        Permitted,
    ),
    case("write is not promote", Developer, Promote, Staging, Denied),
    case(
        "a permission binds to its repository alone",
        Developer,
        Read,
        Releases,
        Denied,
    ),
    case(
        "the pipeline publishes",
        Pipeline,
        Write,
        Releases,
        Permitted,
    ),
    case(
        "the pipeline cannot walk through the gate",
        Pipeline,
        Promote,
        Releases,
        Denied,
    ),
    case(
        "the pipeline reads nothing it was not granted",
        Pipeline,
        Read,
        Releases,
        Denied,
    ),
    case(
        "promote is its own permission",
        Lead,
        Promote,
        Releases,
        Permitted,
    ),
    case(
        "waive is its own permission",
        Lead,
        Waive,
        Releases,
        Permitted,
    ),
    case(
        "set policy is its own permission",
        Lead,
        SetPolicy,
        Releases,
        Permitted,
    ),
    case(
        "promote does not imply write",
        Lead,
        Write,
        Releases,
        Denied,
    ),
    case(
        "set policy does not imply administer",
        Lead,
        Administer,
        Releases,
        Denied,
    ),
    case(
        "the install administrator administers the install",
        InstallAdministrator,
        Administer,
        Install,
        Permitted,
    ),
    case(
        "administering the install grants no repository",
        InstallAdministrator,
        Read,
        Staging,
        Denied,
    ),
    case(
        "administering the install is not administering a repository",
        InstallAdministrator,
        Administer,
        Staging,
        Denied,
    ),
    case(
        "a repository permission says nothing of the install",
        Lead,
        Administer,
        Install,
        Denied,
    ),
    case(
        "a revoked grant permits nothing",
        Departed,
        Read,
        Staging,
        Denied,
    ),
    case(
        "nothing is permitted by default: read",
        Stranger,
        Read,
        Staging,
        Denied,
    ),
    case(
        "nothing is permitted by default: write",
        Stranger,
        Write,
        Staging,
        Denied,
    ),
    case(
        "nothing is permitted by default: promote",
        Stranger,
        Promote,
        Releases,
        Denied,
    ),
    case(
        "nothing is permitted by default: waive",
        Stranger,
        Waive,
        Releases,
        Denied,
    ),
    case(
        "nothing is permitted by default: set policy",
        Stranger,
        SetPolicy,
        Releases,
        Denied,
    ),
    case(
        "nothing is permitted by default: administer",
        Stranger,
        Administer,
        Install,
        Denied,
    ),
    case(
        "anonymous read is per repository",
        Anonymous,
        Read,
        Public,
        Permitted,
    ),
    case(
        "anonymous read is off by default",
        Anonymous,
        Read,
        Staging,
        Denied,
    ),
    case(
        "anonymous read is read only",
        Anonymous,
        Write,
        Public,
        Denied,
    ),
    case(
        "anonymous never administers",
        Anonymous,
        Administer,
        Install,
        Denied,
    ),
    case(
        "what anyone may read, a principal may read",
        Stranger,
        Read,
        Public,
        Permitted,
    ),
    case(
        "what anyone may read, no principal may write by it",
        Stranger,
        Write,
        Public,
        Denied,
    ),
    case(
        "the system writes for its housekeeping, by rule",
        System,
        Write,
        Staging,
        Permitted,
    ),
    case(
        "the system promotes nothing",
        System,
        Promote,
        Releases,
        Denied,
    ),
    case(
        "the system administers nothing",
        System,
        Administer,
        Install,
        Denied,
    ),
    case(
        "a principal writes its own credentials, by rule",
        Developer,
        Write,
        DeveloperPrincipal,
        Permitted,
    ),
    case(
        "writing its own credentials is not administering them",
        Developer,
        Administer,
        DeveloperPrincipal,
        Denied,
    ),
    case(
        "a principal never writes another's credentials",
        Stranger,
        Write,
        DeveloperPrincipal,
        Denied,
    ),
    case(
        "administering the install writes no principal's credentials",
        InstallAdministrator,
        Write,
        DeveloperPrincipal,
        Denied,
    ),
    case(
        "the system writes no principal's credentials",
        System,
        Write,
        DeveloperPrincipal,
        Denied,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY_ACTION: [Action; 6] = [Read, Write, Promote, Waive, SetPolicy, Administer];

    #[test]
    fn every_action_is_both_permitted_and_denied_somewhere_in_the_table() {
        for action in EVERY_ACTION {
            for outcome in [Permitted, Denied] {
                assert!(
                    CASES
                        .iter()
                        .any(|case| case.action == action && case.expected == outcome),
                    "no case where {action:?} is {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn no_two_cases_share_a_name() {
        let mut names: Vec<_> = CASES.iter().map(|case| case.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CASES.len());
    }
}
