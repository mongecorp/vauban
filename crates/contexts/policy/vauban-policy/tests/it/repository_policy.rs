use time::OffsetDateTime;
use time::macros::datetime;
use vauban_composition::contract::{CompositionQuality, UnknownReason};
use vauban_policy::domain::{ArtefactFacts, AuthoredRule, Policy, Rule, Verdict, VerdictKey};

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
    }
}

fn unsigned_facts() -> ArtefactFacts {
    ArtefactFacts {
        authority: uuid::Uuid::nil(),
        artefact: "sha256:aaaa".to_owned(),
        repository: "team/app".to_owned(),
        waivers: vec![],
        composition: CompositionQuality::Complete,
        findings: vec![],
        occurrences: vec![],
        is_signature_verified: false,
        provenance: None,
        pushed_at: NOW,
        advisories_refreshed_at: NOW,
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

fn is_refused(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::NonCompliant { .. })
}

#[test]
fn a_repository_inherits_every_rule_of_the_policy() {
    let policy = signature_required_except_in(&[]).for_repository("team/app");
    assert!(is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

#[test]
fn a_rule_disabled_for_a_repository_does_not_judge_its_artefacts() {
    let policy = signature_required_except_in(&["team/sandbox"]).for_repository("team/sandbox");
    assert!(!is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

#[test]
fn a_rule_disabled_for_one_repository_still_judges_the_others() {
    let policy = signature_required_except_in(&["team/sandbox"]).for_repository("team/app");
    assert!(is_refused(policy.judge(key(), &unsigned_facts(), NOW)));
}

#[test]
fn the_default_policy_refuses_unknown_composition() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        is_signature_verified: true,
        ..unsigned_facts()
    };
    assert!(is_refused(Policy::default().judge(key(), &facts, NOW)));
}

#[test]
fn the_default_policy_judges_partial_composition_on_what_is_known() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Partial { reasons: vec![] },
        is_signature_verified: true,
        ..unsigned_facts()
    };
    assert!(matches!(
        Policy::default().judge(key(), &facts, NOW),
        Verdict::Compliant { .. }
    ));
}
