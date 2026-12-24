use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_composition::contract::{CompositionQuality, UnknownReason};
use vauban_policy::domain::{
    ArtefactFacts, AuthoredRule, InheritedPolicy, Policy, Rule, Verdict, VerdictKey,
};
use vauban_provenance::contract::ProvenanceRead;
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};

const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);

fn key() -> VerdictKey {
    VerdictKey {
        repository: "team/app".to_owned(),
        artefact_digest: format!("sha256:{}", "ab".repeat(32)),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

fn unsigned_facts() -> ArtefactFacts {
    ArtefactFacts {
        authority: uuid::Uuid::nil(),
        artefact: "sha256:aaaa".to_owned(),
        repository: "team/app".to_owned(),
        waivers: vec![],
        composition: CompositionQuality::Complete,
        is_composed: true,
        findings: vec![],
        occurrences: vec![],
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        trusted_by: None,
        provenance: ProvenanceRead::Attached(Vec::new()),
        aged_from: NOW,
        advisories_refreshed_at: NOW,
        signed_index: None,
        supplied: None,
        index_provenances: vec![],
    }
}

fn signature_required_except_in(repositories: &[&str]) -> Policy {
    Policy::new(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: repositories.iter().map(|name| name.to_string()).collect(),
        rule: Rule::SignatureRequired,
    }])
    .expect("one rule")
}

/// The rules a repository declared as `name` inherits where a signature is required except in
/// `exempted`.
fn as_declared(exempted: &[&str], name: &str) -> Policy {
    InheritedPolicy::new(signature_required_except_in(exempted), []).by_declared(name)
}

fn is_refused(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::NonCompliant { .. })
}

#[test]
fn a_repository_inherits_every_rule_of_the_policy() {
    let policy = as_declared(&[], "team/app");
    assert!(is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

#[test]
fn a_rule_disabled_for_a_repository_does_not_judge_its_artefacts() {
    let policy = as_declared(&["team/sandbox"], "team/sandbox");
    assert!(!is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

#[test]
fn a_rule_disabled_for_one_repository_still_judges_the_others() {
    let policy = as_declared(&["team/sandbox"], "team/app");
    assert!(is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

const HUB: Uuid = Uuid::from_u128(1);
const TEAM_APP: Uuid = Uuid::from_u128(2);

/// Whether an unsigned image of `repository`, reached under the declared `authority`, is refused
/// where a signature is required except in `exempted`.
fn is_refused_in(repository: &str, authority: Uuid, exempted: &[&str]) -> bool {
    let declared = [(HUB, "hub".to_owned()), (TEAM_APP, "team/app".to_owned())];
    let policy = InheritedPolicy::new(signature_required_except_in(exempted), declared);
    let policy = policy.by_reached(repository, authority);
    is_refused(policy.judge(key(), &unsigned_facts(), NOW))
}

#[test]
fn a_rule_disabled_for_a_declared_repository_does_not_judge_what_is_reached_under_it() {
    assert!(!is_refused_in("hub/library/nginx", HUB, &["hub"]));
}

#[test]
fn a_rule_disabled_for_a_declared_repository_does_not_judge_what_it_holds_itself() {
    assert!(!is_refused_in("hub", HUB, &["hub"]));
}

#[test]
fn a_rule_disabled_for_a_repository_still_judges_one_declared_under_a_longer_name() {
    assert!(is_refused_in("team/app", TEAM_APP, &["team"]));
}

#[test]
fn a_rule_disabled_for_one_image_of_a_declared_repository_does_not_judge_it() {
    assert!(!is_refused_in(
        "hub/library/nginx",
        HUB,
        &["hub/library/nginx"]
    ));
}

#[test]
fn a_rule_disabled_for_one_image_of_a_declared_repository_still_judges_the_others() {
    assert!(is_refused_in(
        "hub/library/redis",
        HUB,
        &["hub/library/nginx"]
    ));
}

#[test]
fn the_default_policy_refuses_unknown_composition() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        signature: signed_by_a_trusted_signer(),
        ..unsigned_facts()
    };
    assert!(is_refused(Policy::default().judge(key(), &facts, NOW)));
}

#[test]
fn the_default_policy_refuses_an_artefact_of_a_type_nothing_composes() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        is_composed: false,
        signature: signed_by_a_trusted_signer(),
        ..unsigned_facts()
    };
    assert!(is_refused(Policy::default().judge(key(), &facts, NOW)));
}

#[test]
fn the_default_policy_judges_partial_composition_on_what_is_known() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Partial { reasons: vec![] },
        signature: signed_by_a_trusted_signer(),
        ..unsigned_facts()
    };
    assert!(matches!(
        Policy::default().judge(key(), &facts, NOW),
        Verdict::Compliant { .. }
    ));
}

fn signed_by_a_trusted_signer() -> SignatureStanding {
    SignatureStanding::Trusted {
        identity: "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main"
            .to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
        is_promised_only: false,
    }
}
