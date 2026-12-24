use std::sync::atomic::{AtomicUsize, Ordering};

use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::PoliciesUnderNames;
use vauban_policy::application::port::{
    InheritedPolicies, Policies, PoliciesError, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::domain::{AuthoredRule, InheritedPolicy, Policy, Rule};

/// A signature required at version 3, except in the repositories named.
struct InForce(Vec<String>);

impl Policies for InForce {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        let signed = AuthoredRule {
            id: "signed".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: self.0.clone(),
            rule: Rule::SignatureRequired,
        };
        Ok((3, Policy::new(vec![signed]).expect("one rule")))
    }

    async fn current_version(&self) -> Result<i64, PoliciesError> {
        Ok(3)
    }

    async fn supersede(&self, _: i64, _: &Policy) -> Result<i64, PoliciesError> {
        unreachable!("no policy is saved here")
    }
}

const HUB: Uuid = Uuid::from_u128(1);

/// The one declared repository, `hub`, counting how often it is asked, unless unreadable.
#[derive(Default)]
struct Declared {
    asked: AtomicUsize,
    is_unreadable: bool,
}

impl RepositoryNames for &Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if self.is_unreadable {
            return Err(RepositoryNamesError("the database is gone".into()));
        }
        Ok(vec![(HUB, "hub".to_owned())])
    }
}

async fn inherited(
    exempted: &[&str],
    names: &Declared,
) -> Result<(i64, InheritedPolicy), PoliciesError> {
    let exempted = exempted.iter().map(|name| (*name).to_owned()).collect();
    let policies = PoliciesUnderNames {
        policies: InForce(exempted),
        names,
    };
    policies.current().await
}

#[tokio::test]
async fn a_rule_disabled_for_a_declared_repository_is_not_inherited_by_what_is_reached_under_it() {
    let (version, policy) = inherited(&["hub"], &Declared::default())
        .await
        .expect("the policy is readable");

    let rules = policy.by_reached("hub/library/nginx", HUB).rules().len();
    assert_eq!((version, rules), (3, 0));
}

#[tokio::test]
async fn no_repository_is_asked_for_while_no_rule_is_disabled_for_one() {
    let names = Declared::default();

    inherited(&[], &names)
        .await
        .expect("the policy is readable");

    assert_eq!(names.asked.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn the_policy_is_unavailable_while_the_repositories_a_rule_is_disabled_for_are_unreadable() {
    let names = Declared {
        is_unreadable: true,
        ..Declared::default()
    };

    let policy = inherited(&["hub"], &names).await;

    assert!(matches!(policy, Err(PoliciesError::Unavailable(_))));
}
