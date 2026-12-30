use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use vauban_composition::contract::{
    Component, CompositionQuality, Licence, Occurrence, UnknownReason,
};
use vauban_intel::contract::BaseScore;
use vauban_intel::contract::Scoring;
use vauban_policy::domain::{
    ArtefactFacts, AuthoredRule, Finding, Judged, LONGEST_EXPRESSION_KEPT, LicenceShortfall,
    Policy, ProvenanceShortfall, RefusalKind, Rule, Severity, SuppliedComposition, SupplySigner,
    SupplyStanding, UnevaluableReason, Verdict, VerdictKey, Waiver, WaiverRequest, WaiverScope,
};
use vauban_provenance::contract::ProvenanceRead;
use vauban_provenance::contract::{
    AttachedProvenance, AttestationStanding, SignatureShortfall, SignatureStanding,
};

const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);
const AUTHORITY: uuid::Uuid = uuid::Uuid::from_u128(42);
const CI: &str = "https://github.com/actions/runner";
const SOURCE: &str = "https://github.com/example/app";
const ATTESTATION: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";
const ANOTHER_ATTESTATION: &str =
    "sha256:6666666666666666666666666666666666666666666666666666666666666666";
const RELEASE: &str =
    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";

fn trusted() -> AttestationStanding {
    AttestationStanding::Trusted {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
    }
}

fn signed_by_untrusted() -> AttestationStanding {
    AttestationStanding::SignedByUntrusted {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
    }
}

/// A provenance claiming `CI` built the artefact from `SOURCE`, standing as `standing`.
fn attached(attestation: &str, standing: AttestationStanding) -> AttachedProvenance {
    AttachedProvenance {
        attestation_digest: attestation.to_owned(),
        builder: CI.to_owned(),
        source: SOURCE.to_owned(),
        standing,
    }
}

fn provenanced(attached: Vec<AttachedProvenance>) -> ArtefactFacts {
    ArtefactFacts {
        provenance: ProvenanceRead::Attached(attached),
        ..clean_facts()
    }
}

fn required(builder: Option<&str>, source: Option<&str>) -> Policy {
    only(Rule::ProvenanceRequired {
        builder: builder.map(str::to_owned),
        source: source.map(str::to_owned),
    })
}

fn provenance_shortfall(verdict: Verdict) -> Option<ProvenanceShortfall> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.provenance,
        _ => None,
    }
}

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

fn authored(id: &str, rule: Rule) -> AuthoredRule {
    AuthoredRule {
        id: id.to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule,
    }
}

fn policy_of(rules: Vec<AuthoredRule>) -> Policy {
    Policy::new(rules).expect("distinct rule identifiers")
}

fn only(rule: Rule) -> Policy {
    policy_of(vec![authored("the-rule", rule)])
}

fn finding(component: &str, severity: Severity) -> Finding {
    Finding {
        advisory: "CVE-2026-1234".to_owned(),
        component: component.to_owned(),
        path: "/var/lib/dpkg/status".to_owned(),
        severity,
        is_severity_stated: true,
        is_version_compared: true,
        is_informational: false,
        scoring: Scoring::read(BaseScore::new(7.5)),
        fixed_version: None,
    }
}

fn clean_facts() -> ArtefactFacts {
    ArtefactFacts {
        artefact: "sha256:aaaa".to_owned(),
        repository: "team/app".to_owned(),
        authority: AUTHORITY,
        waivers: vec![],
        composition: CompositionQuality::Complete,
        is_composed: true,
        findings: vec![],
        occurrences: vec![],
        signature: signed_by_a_trusted_signer(),
        trusted_by: None,
        provenance: ProvenanceRead::Attached(vec![attached(ATTESTATION, trusted())]),
        aged_from: NOW - Duration::days(1),
        advisories_refreshed_at: NOW - Duration::hours(1),
        signed_index: None,
        supplied: None,
        index_provenances: vec![],
    }
}

fn licensed(licence: Licence) -> ArtefactFacts {
    ArtefactFacts {
        occurrences: vec![Occurrence {
            component: Component {
                purl: "pkg:npm/left-pad@1.3.0".to_owned(),
                purl_type: "npm".to_owned(),
                namespace: None,
                name: "left-pad".to_owned(),
                version: "1.3.0".to_owned(),
                licence,
                source: None,
            },
            path: "/app/node_modules/left-pad/package.json".to_owned(),
            layer: "sha256:0000".to_owned(),
        }],
        ..clean_facts()
    }
}

fn expression(text: &str) -> Licence {
    Licence::Expression(text.to_owned())
}

fn licences(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

fn with_finding(finding: Finding) -> ArtefactFacts {
    ArtefactFacts {
        findings: vec![finding],
        ..clean_facts()
    }
}

fn refusing_rule(verdict: Verdict) -> Option<String> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => Some(denial.rule),
        _ => None,
    }
}

fn is_compliant(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Compliant { .. })
}

#[test]
fn facts_every_rule_accepts_are_compliant() {
    let policy = policy_of(vec![
        authored(
            "worst",
            Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        ),
        authored("signed", Rule::SignatureRequired),
        authored(
            "composition",
            Rule::CompositionQuality {
                refuses_partial: true,
                accepts_signed_supply: false,
            },
        ),
    ]);
    assert_eq!(
        policy.judge(key(), &clean_facts(), NOW),
        Verdict::Compliant { key: key() }
    );
}

#[test]
fn refuses_a_finding_at_the_severity_threshold() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::High));
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn accepts_a_finding_below_the_severity_threshold() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium));
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn refuses_a_finding_at_the_score_threshold() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

fn is_severity_stated(verdict: Verdict) -> Option<bool> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.is_severity_stated,
        _ => None,
    }
}

#[test]
fn a_refusal_by_any_rule_on_findings_says_the_version_could_not_be_compared() {
    let facts = with_finding(Finding {
        is_version_compared: false,
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical)
    });
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    let is_version_compared = match verdict {
        Verdict::NonCompliant { denial, .. } => denial.is_version_compared,
        _ => None,
    };
    assert_eq!(is_version_compared, Some(false));
}

fn unstated(component: &str) -> Finding {
    Finding {
        is_severity_stated: false,
        ..finding(component, Severity::Critical)
    }
}

fn judged_informational(rule: Rule) -> Verdict {
    let facts = with_finding(Finding {
        is_informational: true,
        fixed_version: Some("0.4.46".to_owned()),
        ..unstated("pkg:cargo/chrono@0.4.45")
    });
    only(rule).judge(key(), &facts, NOW)
}

#[test]
fn an_informational_finding_is_not_refused_by_a_severity_rule() {
    let verdict = judged_informational(Rule::SeverityThreshold {
        minimum: Severity::Low,
    });
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[test]
fn an_informational_finding_is_not_refused_by_a_score_rule() {
    let verdict = judged_informational(Rule::ScoreThreshold { minimum: 0.0 });
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[test]
fn an_informational_finding_is_not_refused_by_a_fix_rule() {
    let verdict = judged_informational(Rule::FixAvailable {
        minimum: Severity::Low,
    });
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[test]
fn a_refusal_by_a_severity_rule_says_whether_the_severity_was_stated() {
    let facts = with_finding(unstated("pkg:deb/debian/openssl@3.0.1"));
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(is_severity_stated(verdict), Some(false));
}

#[test]
fn a_refusal_by_a_fix_rule_says_whether_the_severity_was_stated() {
    let facts = with_finding(Finding {
        fixed_version: Some("3.0.2".to_owned()),
        ..unstated("pkg:deb/debian/openssl@3.0.1")
    });
    let verdict = only(Rule::FixAvailable {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(is_severity_stated(verdict), Some(false));
}

#[test]
fn a_refusal_by_a_score_rule_says_nothing_of_the_severity() {
    let facts = with_finding(unstated("pkg:deb/debian/openssl@3.0.1"));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(is_severity_stated(verdict), None);
}

fn is_score_stated(verdict: Verdict) -> Option<bool> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.is_score_stated,
        _ => None,
    }
}

fn scored(scoring: Scoring) -> Finding {
    Finding {
        scoring,
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical)
    }
}

#[test]
fn a_refusal_by_a_score_rule_over_a_finding_whose_source_states_no_score_says_so() {
    let facts = with_finding(scored(Scoring::NoneStated));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(is_score_stated(verdict), Some(false));
}

#[test]
fn a_refusal_by_a_score_rule_over_a_finding_whose_source_states_its_score_says_so() {
    let facts = with_finding(scored(Scoring::read(BaseScore::new(9.8))));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(is_score_stated(verdict), Some(true));
}

fn kept_severity(verdict: Verdict) -> Option<Severity> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.severity,
        _ => None,
    }
}

#[test]
fn a_refusal_by_a_score_rule_keeps_no_severity_its_source_does_not_state() {
    let facts = with_finding(Finding {
        is_severity_stated: false,
        ..scored(Scoring::NoneStated)
    });
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(kept_severity(verdict), None);
}

#[test]
fn a_refusal_by_a_score_rule_keeps_the_severity_its_source_states() {
    let facts = with_finding(scored(Scoring::NoneStated));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.5 }).judge(key(), &facts, NOW);
    assert_eq!(kept_severity(verdict), Some(Severity::Critical));
}

#[test]
fn a_refusal_by_a_severity_rule_says_nothing_of_the_score() {
    let facts = with_finding(scored(Scoring::NoneStated));
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(is_score_stated(verdict), None);
}

#[test]
fn accepts_a_finding_below_the_score_threshold() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.6 }).judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_finding_not_scored_yet_is_not_refused_by_a_score_rule() {
    let facts = with_finding(Finding {
        scoring: Scoring::NotScoredYet,
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium)
    });
    let verdict = only(Rule::ScoreThreshold { minimum: 0.0 }).judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_finding_read_with_no_score_stated_is_refused_as_one_of_the_highest() {
    let facts = with_finding(Finding {
        scoring: Scoring::NoneStated,
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium)
    });
    let verdict = only(Rule::ScoreThreshold { minimum: 10.0 }).judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_refusal_by_a_score_rule_names_the_advisory_and_its_score() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.0 }).judge(key(), &facts, NOW);
    let named = match verdict {
        Verdict::NonCompliant { denial, .. } => Some((denial.advisory, denial.score)),
        _ => None,
    };
    assert_eq!(
        named,
        Some((Some("CVE-2026-1234".to_owned()), BaseScore::new(7.5)))
    );
}

#[test]
fn a_refusal_for_a_scored_finding_tells_the_client_the_advisory_and_its_score() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium));
    let verdict = only(Rule::ScoreThreshold { minimum: 7.0 }).judge(key(), &facts, NOW);
    let explained = match verdict {
        Verdict::NonCompliant { denial, .. } => denial.explanation(),
        _ => None,
    };
    assert_eq!(
        explained.as_deref(),
        Some("It is affected by CVE-2026-1234, whose CVSS base score is 7.5.")
    );
}

#[test]
fn refuses_a_fixable_finding_at_the_minimum_severity() {
    let facts = with_finding(Finding {
        fixed_version: Some("3.0.2".to_owned()),
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::High)
    });
    let verdict = only(Rule::FixAvailable {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn accepts_a_finding_no_fix_exists_for() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical));
    let verdict = only(Rule::FixAvailable {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn accepts_a_fixable_finding_below_the_minimum_severity() {
    let facts = with_finding(Finding {
        fixed_version: Some("3.0.2".to_owned()),
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Medium)
    });
    let verdict = only(Rule::FixAvailable {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn refuses_unknown_composition_under_the_composition_rule() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        ..clean_facts()
    };
    let verdict = only(Rule::CompositionQuality {
        refuses_partial: false,
        accepts_signed_supply: false,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

/// An artefact of a type composition reads nothing of: a chart, or any other OCI artefact.
fn of_a_type_nothing_composes() -> ArtefactFacts {
    ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        is_composed: false,
        ..clean_facts()
    }
}

#[test]
fn the_composition_rule_judges_nothing_of_an_artefact_of_a_type_nothing_composes() {
    let verdict = only(Rule::CompositionQuality {
        refuses_partial: true,
        accepts_signed_supply: false,
    })
    .judge(key(), &of_a_type_nothing_composes(), NOW);
    assert_eq!(
        verdict,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::CompositionUnknown,
        }
    );
}

#[test]
fn an_artefact_of_a_type_nothing_composes_is_refused_where_its_components_must_be_known() {
    let verdict = only(Rule::ComponentsKnown).judge(key(), &of_a_type_nothing_composes(), NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("it is refused: {verdict:?}");
    };
    assert_eq!(denial.refusal_kind(), Some(RefusalKind::Components));
}

#[test]
fn an_image_vauban_could_not_read_is_left_to_the_composition_rule() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        ..clean_facts()
    };
    let verdict = only(Rule::ComponentsKnown).judge(key(), &facts, NOW);
    assert!(
        matches!(verdict, Verdict::Unevaluable { .. }),
        "{verdict:?}"
    );
}

#[test]
fn an_image_whose_components_are_known_is_no_concern_of_the_components_rule() {
    let verdict = only(Rule::ComponentsKnown).judge(key(), &clean_facts(), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_signed_sbom_makes_the_components_of_an_artefact_nothing_composes_known() {
    let facts = ArtefactFacts {
        is_composed: false,
        ..supplied(3, 0)
    };
    assert!(is_compliant(only(Rule::ComponentsKnown).judge(
        key(),
        &facts,
        NOW
    )));
}

#[test]
fn a_refusal_for_unknown_components_says_what_clears_it() {
    let verdict = only(Rule::ComponentsKnown).judge(key(), &of_a_type_nothing_composes(), NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("it is refused: {verdict:?}");
    };
    assert_eq!(
        denial.explanation().as_deref(),
        Some(
            "Vauban does not know its components: it reads none in an artefact of this type. That is \
             not a known vulnerability. An SBOM of it, pushed as its referrer and signed by a signer \
             team/app trusts, clears it unless a licence rule applies there; so does team/app's \
             policy disabling this rule."
        )
    );
}

#[test]
fn the_signature_rule_refuses_an_unsigned_artefact_of_a_type_nothing_composes() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..of_a_type_nothing_composes()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn refuses_partial_composition_when_the_rule_says_so() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Partial { reasons: vec![] },
        ..clean_facts()
    };
    let verdict = only(Rule::CompositionQuality {
        refuses_partial: true,
        accepts_signed_supply: false,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn judges_partial_composition_on_what_is_known_otherwise() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Partial { reasons: vec![] },
        ..clean_facts()
    };
    let verdict = only(Rule::CompositionQuality {
        refuses_partial: false,
        accepts_signed_supply: false,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn unknown_composition_no_rule_refuses_is_unevaluable_rather_than_compliant() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        ..clean_facts()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    assert_eq!(
        verdict,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::CompositionUnknown,
        }
    );
}

#[test]
fn refuses_an_unsigned_artefact_when_a_signature_is_required() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn refuses_an_artefact_without_provenance_when_provenance_is_required() {
    let facts = ArtefactFacts {
        provenance: ProvenanceRead::Attached(Vec::new()),
        ..clean_facts()
    };
    let rule = Rule::ProvenanceRequired {
        builder: None,
        source: None,
    };
    assert_eq!(
        refusing_rule(only(rule).judge(key(), &facts, NOW)),
        Some("the-rule".to_owned())
    );
}

#[test]
fn accepts_provenance_from_the_required_builder_and_source() {
    let rule = Rule::ProvenanceRequired {
        builder: Some(CI.to_owned()),
        source: Some(SOURCE.to_owned()),
    };
    assert!(is_compliant(only(rule).judge(key(), &clean_facts(), NOW)));
}

#[test]
fn refuses_provenance_from_another_builder() {
    let rule = Rule::ProvenanceRequired {
        builder: Some("https://ci.example/elsewhere".to_owned()),
        source: None,
    };
    assert_eq!(
        refusing_rule(only(rule).judge(key(), &clean_facts(), NOW)),
        Some("the-rule".to_owned())
    );
}

#[test]
fn refuses_provenance_from_another_source() {
    let rule = Rule::ProvenanceRequired {
        builder: None,
        source: Some("https://github.com/example/fork".to_owned()),
    };
    assert_eq!(
        refusing_rule(only(rule).judge(key(), &clean_facts(), NOW)),
        Some("the-rule".to_owned())
    );
}

#[test]
fn refuses_an_artefact_with_no_provenance_attached_saying_none_is() {
    let verdict = required(None, None).judge(key(), &provenanced(Vec::new()), NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: None,
            required_source: None,
        })
    );
}

#[test]
fn refuses_an_image_whose_upstream_could_not_be_asked_for_a_provenance_saying_so() {
    let facts = ArtefactFacts {
        provenance: ProvenanceRead::UpstreamNotAsked,
        ..clean_facts()
    };

    let verdict = required(None, None).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: true,
            required_builder: None,
            required_source: None,
        })
    );
}

#[test]
fn refuses_a_package_saying_provenance_is_read_for_images_only() {
    let facts = ArtefactFacts {
        provenance: ProvenanceRead::NotReadForPackages,
        ..clean_facts()
    };

    let verdict = required(None, None).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::NotReadForPackages)
    );
}

#[test]
fn refuses_provenance_signed_only_by_an_untrusted_signer_naming_the_attestation_and_signer() {
    let facts = provenanced(vec![attached(ATTESTATION, signed_by_untrusted())]);

    let verdict = required(Some(CI), None).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::SignedByUntrusted {
            attestation: ATTESTATION.to_owned(),
            identity: RELEASE.to_owned(),
            issuer: GITHUB.to_owned(),
        })
    );
}

#[test]
fn refuses_provenance_whose_signature_does_not_hold_naming_the_attestation_and_why() {
    let unverified = AttestationStanding::Unverified("it is about another artefact".to_owned());
    let facts = provenanced(vec![attached(ATTESTATION, unverified)]);

    let verdict = required(None, None).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::Unverified {
            is_yet_to_read: false,
            attestation: ATTESTATION.to_owned(),
            why: "it is about another artefact".to_owned(),
            required_builder: None,
            required_source: None,
        })
    );
}

#[test]
fn names_the_provenance_a_trusted_signer_made_with_an_algorithm_not_accepted_before_a_stranger_s() {
    let why = "it is signed with ECDSA P-256, which the repository does not accept";
    let unaccepted = AttestationStanding::Unaccepted {
        why: why.to_owned(),
        is_yet_to_read: false,
    };
    let stranger = format!("sha256:{}", "77".repeat(32));
    let facts = provenanced(vec![
        attached(&stranger, signed_by_untrusted()),
        attached(ATTESTATION, unaccepted),
    ]);

    let verdict = required(None, None).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::Unverified {
            is_yet_to_read: false,
            attestation: ATTESTATION.to_owned(),
            why: why.to_owned(),
            required_builder: None,
            required_source: None,
        })
    );
}

#[test]
fn refuses_trusted_provenance_from_another_builder_naming_what_it_claims_and_what_is_required() {
    let verdict =
        required(Some("https://ci.example/elsewhere"), None).judge(key(), &clean_facts(), NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::BuiltElsewhere {
            attestation: ATTESTATION.to_owned(),
            builder: CI.to_owned(),
            source: SOURCE.to_owned(),
            required_builder: Some("https://ci.example/elsewhere".to_owned()),
            required_source: None,
        })
    );
}

#[test]
fn names_a_trusted_provenance_before_an_untrusted_one_when_none_matches() {
    let facts = provenanced(vec![
        attached(ATTESTATION, signed_by_untrusted()),
        attached(ANOTHER_ATTESTATION, trusted()),
    ]);

    let verdict = required(None, Some("https://github.com/example/fork")).judge(key(), &facts, NOW);

    assert!(matches!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::BuiltElsewhere { attestation, .. }) if attestation == ANOTHER_ATTESTATION
    ));
}

/// A trusted provenance naming another builder than `CI`.
fn built_elsewhere() -> AttachedProvenance {
    AttachedProvenance {
        builder: "https://ci.example/elsewhere".to_owned(),
        ..attached(ANOTHER_ATTESTATION, trusted())
    }
}

/// A provenance by a trusted signer whose algorithm is not read yet.
fn yet_to_read() -> AttestationStanding {
    AttestationStanding::Unaccepted {
        why: "its algorithm is not read yet".to_owned(),
        is_yet_to_read: true,
    }
}

/// The attestation an artefact carrying `attached` is refused on where a provenance by `CI` is
/// required, and whether that refusal awaits what is not read.
fn refused_on(attached: Vec<AttachedProvenance>) -> (Option<String>, bool) {
    let verdict = required(Some(CI), None).judge(key(), &provenanced(attached), NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        return (None, false);
    };
    let attestation = match &denial.provenance {
        Some(
            ProvenanceShortfall::BuiltElsewhere { attestation, .. }
            | ProvenanceShortfall::Unverified { attestation, .. },
        ) => Some(attestation.clone()),
        _ => None,
    };
    (attestation, denial.is_awaiting_what_is_not_read())
}

#[test]
fn awaits_the_provenance_naming_what_is_required_read_after_one_built_elsewhere() {
    let refused = refused_on(vec![
        built_elsewhere(),
        attached(ATTESTATION, yet_to_read()),
    ]);

    assert_eq!(refused, (Some(ATTESTATION.to_owned()), true));
}

#[test]
fn awaits_the_provenance_naming_what_is_required_read_before_one_built_elsewhere() {
    let refused = refused_on(vec![
        attached(ATTESTATION, yet_to_read()),
        built_elsewhere(),
    ]);

    assert_eq!(refused, (Some(ATTESTATION.to_owned()), true));
}

#[test]
fn does_not_await_a_provenance_built_elsewhere() {
    let refused = refused_on(vec![
        built_elsewhere(),
        AttachedProvenance {
            standing: yet_to_read(),
            attestation_digest: ATTESTATION.to_owned(),
            ..built_elsewhere()
        },
    ]);

    assert_eq!(refused, (Some(ANOTHER_ATTESTATION.to_owned()), false));
}

#[test]
fn names_the_provenance_built_elsewhere_once_the_other_s_algorithm_is_read_and_not_accepted() {
    let not_accepted = AttestationStanding::Unaccepted {
        why: "its algorithm is not accepted".to_owned(),
        is_yet_to_read: false,
    };

    let refused = refused_on(vec![attached(ATTESTATION, not_accepted), built_elsewhere()]);

    assert_eq!(refused, (Some(ANOTHER_ATTESTATION.to_owned()), false));
}

#[test]
fn a_refusal_awaiting_a_provenance_not_read_yet_is_judged_again_within_minutes() {
    let policy = required(Some(CI), None);
    let facts = provenanced(vec![
        built_elsewhere(),
        attached(ATTESTATION, yet_to_read()),
    ]);
    let verdict = policy.judge(key(), &facts, NOW);

    let holds_until = policy.holds_until(&verdict, &facts, NOW);

    assert_eq!(holds_until, Some(NOW + Duration::minutes(5)));
}

#[test]
fn passes_an_artefact_one_of_whose_provenances_a_trusted_signer_vouches_for() {
    let facts = provenanced(vec![
        attached(ATTESTATION, signed_by_untrusted()),
        attached(ANOTHER_ATTESTATION, trusted()),
    ]);

    let verdict = required(Some(CI), Some(SOURCE)).judge(key(), &facts, NOW);

    assert!(is_compliant(verdict));
}

#[test]
fn refuses_provenance_claiming_the_required_builder_when_no_trusted_signer_vouches_for_it() {
    let facts = provenanced(vec![attached(ATTESTATION, signed_by_untrusted())]);

    let verdict = required(Some(CI), Some(SOURCE)).judge(key(), &facts, NOW);

    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn refuses_an_artefact_older_than_the_staleness_limit() {
    let facts = ArtefactFacts {
        aged_from: NOW - Duration::days(31),
        ..clean_facts()
    };
    let verdict = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_refusal_for_age_names_when_the_age_is_counted_from() {
    let facts = ArtefactFacts {
        aged_from: NOW - Duration::days(31),
        ..clean_facts()
    };
    let verdict = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    })
    .judge(key(), &facts, NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("not refused: {verdict:?}");
    };
    assert_eq!(denial.age_counted_from, Some(facts.aged_from));
}

#[test]
fn accepts_an_artefact_exactly_at_the_staleness_limit() {
    let facts = ArtefactFacts {
        aged_from: NOW - Duration::days(30),
        ..clean_facts()
    };
    let verdict = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn refuses_when_advisory_data_is_older_than_its_limit() {
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::hours(25),
        ..clean_facts()
    };
    let verdict = only(Rule::AdvisoryDataStaleness {
        maximum_age_hours: 24,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn accepts_advisory_data_exactly_at_its_limit() {
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::hours(24),
        ..clean_facts()
    };
    let verdict = only(Rule::AdvisoryDataStaleness {
        maximum_age_hours: 24,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn the_denial_names_the_first_rule_that_fires_in_policy_order() {
    let policy = policy_of(vec![
        authored("signed", Rule::SignatureRequired),
        authored(
            "worst",
            Rule::SeverityThreshold {
                minimum: Severity::Low,
            },
        ),
        authored(
            "fixable",
            Rule::FixAvailable {
                minimum: Severity::Low,
            },
        ),
    ]);
    let facts = with_finding(Finding {
        fixed_version: Some("3.0.2".to_owned()),
        ..finding("pkg:deb/debian/openssl@3.0.1", Severity::High)
    });
    assert_eq!(
        refusing_rule(policy.judge(key(), &facts, NOW)),
        Some("worst".to_owned())
    );
}

#[test]
fn the_denial_names_the_author_and_last_change_of_the_rule() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };
    let Verdict::NonCompliant { denial, .. } =
        only(Rule::SignatureRequired).judge(key(), &facts, NOW)
    else {
        panic!("an unsigned artefact is refused");
    };
    assert_eq!(
        (denial.rule_author, denial.rule_modified_at),
        ("alice".to_owned(), datetime!(2026-12-01 09:00 UTC))
    );
}

#[test]
fn the_same_policy_refuses_the_same_finding_in_every_ecosystem() {
    let policy = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    });
    let refused: Vec<_> = [
        "pkg:deb/debian/openssl@3.0.1",
        "pkg:npm/lodash@4.17.20",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
    ]
    .map(|component| {
        refusing_rule(policy.judge(
            key(),
            &with_finding(finding(component, Severity::High)),
            NOW,
        ))
    })
    .into();
    assert_eq!(refused, vec![Some("the-rule".to_owned()); 3]);
}

#[test]
fn refuses_a_licence_outside_the_allow_list() {
    let rule = Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    };
    let verdict = only(rule).judge(key(), &licensed(expression("GPL-3.0-only")), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn accepts_a_choice_of_licences_when_one_is_allowed() {
    let rule = Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    };
    let verdict = only(rule).judge(key(), &licensed(expression("MIT OR GPL-3.0-only")), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn refuses_licences_required_together_when_one_is_not_allowed() {
    let rule = Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    };
    let verdict = only(rule).judge(key(), &licensed(expression("MIT AND GPL-3.0-only")), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn refuses_a_denied_licence() {
    let rule = Rule::LicenceDeny {
        licences: licences(&["GPL-3.0-only"]),
    };
    let verdict = only(rule).judge(key(), &licensed(expression("GPL-3.0-only")), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn accepts_a_choice_of_licences_that_avoids_the_denied_one() {
    let rule = Rule::LicenceDeny {
        licences: licences(&["GPL-3.0-only"]),
    };
    let verdict = only(rule).judge(key(), &licensed(expression("MIT OR GPL-3.0-only")), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn refuses_an_undetermined_licence_under_the_undetermined_licence_rule() {
    let verdict =
        only(Rule::UndeterminedLicence).judge(key(), &licensed(Licence::Undetermined), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn an_undetermined_licence_is_for_the_undetermined_rule_alone_to_judge() {
    let rule = Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    };
    let verdict = only(rule).judge(key(), &licensed(Licence::Undetermined), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn an_expression_no_rule_can_read_counts_as_undetermined() {
    let verdict =
        only(Rule::UndeterminedLicence).judge(key(), &licensed(expression("MIT OR (")), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

fn waived_until(expires_at: OffsetDateTime) -> Waiver {
    granted_by(AUTHORITY, expires_at)
}

fn granted_by(authority: uuid::Uuid, expires_at: OffsetDateTime) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: "CVE-2026-1234".to_owned(),
            scope: WaiverScope::Artefact {
                artefact: "sha256:aaaa".to_owned(),
            },
            authority,
            justification: "Not reachable from the service".to_owned(),
            expires_at,
        },
        NOW - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

#[test]
fn a_waived_finding_no_longer_refuses() {
    let facts = ArtefactFacts {
        waivers: vec![waived_until(NOW + Duration::days(7))],
        ..with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical))
    };
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_finding_whose_waiver_lapsed_refuses_again() {
    let facts = ArtefactFacts {
        waivers: vec![waived_until(NOW)],
        ..with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical))
    };
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_waiver_granted_under_another_authority_does_not_suppress_the_finding() {
    let facts = ArtefactFacts {
        waivers: vec![granted_by(
            uuid::Uuid::from_u128(7),
            NOW + Duration::days(7),
        )],
        ..with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical))
    };
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_waiver_suppresses_its_advisory_only() {
    let facts = ArtefactFacts {
        waivers: vec![waived_until(NOW + Duration::days(7))],
        ..with_finding(Finding {
            advisory: "CVE-2026-9999".to_owned(),
            ..finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical)
        })
    };
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

/// The advisory, component and path the refusal names.
fn refused_finding(verdict: Verdict) -> Option<(Option<String>, Option<String>, Option<String>)> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => {
            Some((denial.advisory, denial.component, denial.path))
        }
        _ => None,
    }
}

#[test]
fn a_severity_refusal_names_the_finding_that_fired() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical));
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(
        refused_finding(verdict),
        Some((
            Some("CVE-2026-1234".to_owned()),
            Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
            Some("/var/lib/dpkg/status".to_owned())
        ))
    );
}

#[test]
fn a_refusal_names_the_unwaived_finding_rather_than_a_waived_one() {
    let facts = ArtefactFacts {
        waivers: vec![waived_until(NOW + Duration::days(7))],
        findings: vec![
            finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical),
            Finding {
                advisory: "CVE-2026-9999".to_owned(),
                ..finding("pkg:deb/debian/zlib@1.2.13", Severity::Critical)
            },
        ],
        ..clean_facts()
    };
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    assert_eq!(
        refused_finding(verdict).and_then(|(advisory, _, _)| advisory),
        Some("CVE-2026-9999".to_owned())
    );
}

#[test]
fn a_licence_refusal_names_the_component_and_its_path_without_an_advisory() {
    let verdict = only(Rule::LicenceDeny {
        licences: licences(&["GPL-3.0-only"]),
    })
    .judge(key(), &licensed(expression("GPL-3.0-only")), NOW);
    assert_eq!(
        refused_finding(verdict),
        Some((
            None,
            Some("pkg:npm/left-pad@1.3.0".to_owned()),
            Some("/app/node_modules/left-pad/package.json".to_owned())
        ))
    );
}

#[test]
fn a_signature_refusal_names_no_finding() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    assert_eq!(refused_finding(verdict), Some((None, None, None)));
}

#[test]
fn a_denial_names_the_authority_of_the_repository_it_was_made_in() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("an unsigned artefact is refused by a rule requiring a signature");
    };
    assert_eq!(denial.authority, Some(AUTHORITY));
}

#[test]
fn a_denial_names_the_repository_the_artefact_and_the_advisory_set_it_was_judged_on() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };
    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("an unsigned artefact is refused by a rule requiring a signature");
    };
    assert_eq!(
        denial.judged,
        Some(Judged {
            repository: key().repository,
            artefact: key().artefact_digest,
            advisory_set: key().advisory_set_version,
        })
    );
}

#[test]
fn a_denial_names_the_severity_and_the_fix_of_the_finding_behind_it() {
    let facts = ArtefactFacts {
        findings: vec![Finding {
            fixed_version: Some("3.0.2".to_owned()),
            ..finding("pkg:deb/debian/openssl@3.0.1", Severity::High)
        }],
        ..clean_facts()
    };
    let verdict = only(Rule::FixAvailable {
        minimum: Severity::High,
    })
    .judge(key(), &facts, NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("a fixable high finding is refused by a rule refusing fixable highs");
    };
    assert_eq!(
        (denial.severity, denial.fixed_version),
        (Some(Severity::High), Some("3.0.2".to_owned()))
    );
}

#[test]
fn what_no_waiver_suppresses_in_holds_until_its_inputs_change() {
    let facts = with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical));

    assert_eq!(facts.waived_until(NOW), None);
}

#[test]
fn what_waivers_suppress_findings_in_holds_until_the_earliest_of_them_expires() {
    let facts = ArtefactFacts {
        waivers: vec![
            waived_until(NOW + Duration::days(7)),
            waived_until(NOW + Duration::days(3)),
        ],
        ..with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical))
    };

    assert_eq!(facts.waived_until(NOW), Some(NOW + Duration::days(3)));
}

#[test]
fn a_waiver_that_covers_none_of_its_findings_does_not_bound_it() {
    let facts = ArtefactFacts {
        waivers: vec![granted_by(
            uuid::Uuid::from_u128(7),
            NOW + Duration::days(3),
        )],
        ..with_finding(finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical))
    };

    assert_eq!(facts.waived_until(NOW), None);
}

fn signed_by_a_trusted_signer() -> SignatureStanding {
    SignatureStanding::Trusted {
        identity: "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main"
            .to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
        is_promised_only: false,
    }
}

fn signature_shortfall(verdict: Verdict) -> Option<SignatureShortfall> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.signature,
        _ => None,
    }
}

#[test]
fn an_unsigned_artefact_is_refused_as_unsigned() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };

    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);

    assert_eq!(
        signature_shortfall(verdict),
        Some(SignatureShortfall::Unsigned)
    );
}

#[test]
fn an_artefact_signed_only_by_signers_its_repository_does_not_trust_is_refused_as_such() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
            identity: "a stranger".to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        }),
        ..clean_facts()
    };

    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);

    assert_eq!(
        signature_shortfall(verdict),
        Some(SignatureShortfall::SignedByUntrusted {
            identity: "a stranger".to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        })
    );
}

#[test]
fn an_artefact_held_where_only_keys_are_trusted_is_refused_as_not_verified_by_key() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::KeysNotVerified),
        ..clean_facts()
    };

    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);

    assert_eq!(
        signature_shortfall(verdict),
        Some(SignatureShortfall::KeysNotVerified)
    );
}

#[test]
fn an_artefact_signed_by_a_signer_its_repository_trusts_passes_a_rule_requiring_a_signature() {
    let verdict = only(Rule::SignatureRequired).judge(key(), &clean_facts(), NOW);

    assert!(is_compliant(verdict));
}

#[test]
fn a_refusal_by_another_rule_names_no_signature_shortfall() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        provenance: ProvenanceRead::Attached(Vec::new()),
        ..clean_facts()
    };
    let rule = Rule::ProvenanceRequired {
        builder: None,
        source: None,
    };

    let verdict = only(rule).judge(key(), &facts, NOW);

    assert_eq!(
        (refusing_rule(verdict.clone()), signature_shortfall(verdict)),
        (Some("the-rule".to_owned()), None)
    );
}

fn held_until(policy: &Policy, facts: &ArtefactFacts) -> Option<OffsetDateTime> {
    let verdict = policy.judge(key(), facts, NOW);
    policy.holds_until(&verdict, facts, NOW)
}

fn pushed_ten_days_ago() -> ArtefactFacts {
    ArtefactFacts {
        aged_from: NOW - Duration::days(10),
        ..clean_facts()
    }
}

#[test]
fn a_refusal_for_what_an_upstream_could_not_be_asked_for_holds_five_minutes() {
    let unasked = SignatureStanding::Untrusted(SignatureShortfall::UpstreamNotAsked);
    let without_signature = ArtefactFacts {
        signature: unasked,
        ..clean_facts()
    };
    let without_provenance = ArtefactFacts {
        provenance: ProvenanceRead::UpstreamNotAsked,
        ..clean_facts()
    };

    let until = Some(NOW + Duration::minutes(5));
    let signed = only(Rule::SignatureRequired);
    assert_eq!(held_until(&signed, &without_signature), until);
    let vouched_for = required(None, None);
    assert_eq!(held_until(&vouched_for, &without_provenance), until);
}

#[test]
fn a_refusal_for_an_algorithm_not_read_yet_holds_five_minutes() {
    let without_signature = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown),
        ..clean_facts()
    };
    let yet_to_read = AttestationStanding::Unaccepted {
        why: "which algorithm its signature was made with is not read yet".to_owned(),
        is_yet_to_read: true,
    };
    let without_provenance = provenanced(vec![attached(ATTESTATION, yet_to_read)]);

    let until = Some(NOW + Duration::minutes(5));
    let signed = only(Rule::SignatureRequired);
    assert_eq!(held_until(&signed, &without_signature), until);
    let vouched_for = required(None, None);
    assert_eq!(held_until(&vouched_for, &without_provenance), until);
}

#[test]
fn a_refusal_of_an_unsigned_artefact_holds_until_its_inputs_change() {
    let unsigned = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };

    assert_eq!(held_until(&only(Rule::SignatureRequired), &unsigned), None);
}

#[test]
fn a_verdict_holds_until_the_artefact_reaches_its_maximum_age() {
    let policy = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    });

    let held_until = held_until(&policy, &pushed_ten_days_ago());

    assert_eq!(held_until, Some(NOW + Duration::days(20)));
}

#[test]
fn a_verdict_holds_until_the_advisory_data_reaches_its_maximum_age() {
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::hours(1),
        ..clean_facts()
    };
    let policy = only(Rule::AdvisoryDataStaleness {
        maximum_age_hours: 24,
    });

    assert_eq!(held_until(&policy, &facts), Some(NOW + Duration::hours(23)));
}

#[test]
fn a_verdict_holds_until_the_earliest_of_its_waivers_and_time_rules() {
    let facts = ArtefactFacts {
        waivers: vec![waived_until(NOW + Duration::days(7))],
        findings: vec![finding("pkg:deb/debian/openssl@3.0.1", Severity::Critical)],
        ..pushed_ten_days_ago()
    };
    let aged_out_after = |maximum_age_days| only(Rule::ArtefactStaleness { maximum_age_days });

    assert_eq!(
        [
            held_until(&aged_out_after(12), &facts),
            held_until(&aged_out_after(30), &facts)
        ],
        [Some(NOW + Duration::days(2)), Some(NOW + Duration::days(7))]
    );
}

#[test]
fn a_verdict_under_no_time_rule_holds_until_its_inputs_change() {
    assert_eq!(
        held_until(&only(Rule::SignatureRequired), &pushed_ten_days_ago()),
        None
    );
}

#[test]
fn an_artefact_refused_for_its_age_stays_refused() {
    let policy = only(Rule::ArtefactStaleness {
        maximum_age_days: 5,
    });

    assert_eq!(held_until(&policy, &pushed_ten_days_ago()), None);
}

#[test]
fn a_refusal_for_stale_advisory_data_is_judged_again_after_five_minutes() {
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::hours(25),
        ..clean_facts()
    };
    let policy = only(Rule::AdvisoryDataStaleness {
        maximum_age_hours: 24,
    });

    assert_eq!(
        held_until(&policy, &facts),
        Some(NOW + Duration::minutes(5))
    );
}

#[test]
fn a_time_rule_after_the_one_that_refuses_does_not_bound_the_verdict() {
    let policy = policy_of(vec![
        authored("signed", Rule::SignatureRequired),
        authored(
            "recent",
            Rule::ArtefactStaleness {
                maximum_age_days: 30,
            },
        ),
    ]);
    let unsigned = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..pushed_ten_days_ago()
    };

    assert_eq!(held_until(&policy, &unsigned), None);
}

#[test]
fn a_maximum_age_past_the_last_date_there_is_never_ends_a_verdict() {
    let policy = only(Rule::ArtefactStaleness {
        maximum_age_days: u32::MAX,
    });

    assert_eq!(held_until(&policy, &pushed_ten_days_ago()), None);
}

#[test]
fn a_rule_refuses_for_old_advisory_data_only_past_its_maximum_age() {
    let within = |maximum_age_hours| Rule::AdvisoryDataStaleness { maximum_age_hours };
    let policy = policy_of(vec![
        authored("within-a-day", within(24)),
        authored("within-two-days", within(48)),
        authored("signed", Rule::SignatureRequired),
    ]);

    let refusing = policy.refusing_for_old_advisory_data(NOW - Duration::hours(25), NOW);

    assert_eq!(refusing, ["within-a-day"]);
}

#[test]
fn a_signature_refusal_names_the_repository_whose_trust_judged_it() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        trusted_by: Some("acme/releases".to_owned()),
        ..clean_facts()
    };

    let Verdict::NonCompliant { denial, .. } =
        only(Rule::SignatureRequired).judge(key(), &facts, NOW)
    else {
        panic!("an unsigned artefact is refused where a signature is required");
    };

    assert_eq!(denial.trusted_by.as_deref(), Some("acme/releases"));
}

#[test]
fn a_refusal_for_no_provenance_names_the_builder_and_source_required() {
    let verdict = required(Some(CI), Some(SOURCE)).judge(key(), &provenanced(Vec::new()), NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: Some(CI.to_owned()),
            required_source: Some(SOURCE.to_owned()),
        })
    );
}

#[test]
fn a_refusal_for_unverified_provenance_names_the_builder_and_source_required() {
    let unverified = AttestationStanding::Unverified("it is about another artefact".to_owned());
    let facts = provenanced(vec![attached(ATTESTATION, unverified)]);

    let verdict = required(None, Some(SOURCE)).judge(key(), &facts, NOW);

    assert_eq!(
        provenance_shortfall(verdict),
        Some(ProvenanceShortfall::Unverified {
            is_yet_to_read: false,
            attestation: ATTESTATION.to_owned(),
            why: "it is about another artefact".to_owned(),
            required_builder: None,
            required_source: Some(SOURCE.to_owned()),
        })
    );
}

#[test]
fn a_refusal_for_provenance_names_the_repository_whose_trust_judged_it() {
    let facts = ArtefactFacts {
        trusted_by: Some("acme/releases".to_owned()),
        ..provenanced(Vec::new())
    };

    let verdict = required(None, None).judge(key(), &facts, NOW);

    assert_eq!(trusted_by(verdict), Some("acme/releases".to_owned()));
}

fn trusted_by(verdict: Verdict) -> Option<String> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.trusted_by,
        _ => None,
    }
}

fn kind_refused(verdict: Verdict) -> Option<RefusalKind> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.kind,
        _ => None,
    }
}

#[test]
fn a_refusal_for_a_finding_is_of_the_finding_kind() {
    let verdict = only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
    .judge(
        key(),
        &with_finding(finding("openssl", Severity::Critical)),
        NOW,
    );

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Finding));
}

#[test]
fn a_refusal_for_a_licence_is_of_the_licence_kind() {
    let rule = Rule::LicenceDeny {
        licences: licences(&["GPL-3.0-only"]),
    };

    let verdict = only(rule).judge(key(), &licensed(expression("GPL-3.0-only")), NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Licence));
}

#[test]
fn a_refusal_for_the_composition_is_of_the_composition_kind() {
    let facts = ArtefactFacts {
        composition: CompositionQuality::Partial { reasons: vec![] },
        ..clean_facts()
    };

    let verdict = only(Rule::CompositionQuality {
        refuses_partial: true,
        accepts_signed_supply: false,
    })
    .judge(key(), &facts, NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Composition));
}

#[test]
fn a_refusal_for_the_artefact_s_age_is_of_the_age_kind() {
    let facts = ArtefactFacts {
        aged_from: NOW - Duration::days(31),
        ..clean_facts()
    };

    let verdict = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    })
    .judge(key(), &facts, NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Age));
}

#[test]
fn a_refusal_for_stale_advisory_data_is_of_the_advisory_data_kind() {
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::hours(25),
        ..clean_facts()
    };

    let verdict = only(Rule::AdvisoryDataStaleness {
        maximum_age_hours: 24,
    })
    .judge(key(), &facts, NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::AdvisoryData));
}

#[test]
fn a_refusal_for_a_signature_is_of_the_signature_kind() {
    let facts = ArtefactFacts {
        signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
        ..clean_facts()
    };

    let verdict = only(Rule::SignatureRequired).judge(key(), &facts, NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Signature));
}

#[test]
fn a_refusal_for_provenance_is_of_the_provenance_kind() {
    let verdict = required(None, None).judge(key(), &provenanced(Vec::new()), NOW);

    assert_eq!(kind_refused(verdict), Some(RefusalKind::Provenance));
}

fn licence_shortfall(verdict: Verdict) -> Option<LicenceShortfall> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.licence,
        _ => None,
    }
}

#[test]
fn a_licence_outside_the_allow_list_is_refused_as_not_allowed_naming_it() {
    let verdict = only(Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    })
    .judge(key(), &licensed(expression("GPL-3.0-only")), NOW);
    assert_eq!(
        licence_shortfall(verdict),
        Some(LicenceShortfall::NotAllowed {
            expression: "GPL-3.0-only".to_owned()
        })
    );
}

#[test]
fn a_denied_licence_is_refused_as_not_allowed_naming_it() {
    let verdict = only(Rule::LicenceDeny {
        licences: licences(&["GPL-3.0-only"]),
    })
    .judge(key(), &licensed(expression("MIT AND GPL-3.0-only")), NOW);
    assert_eq!(
        licence_shortfall(verdict),
        Some(LicenceShortfall::NotAllowed {
            expression: "MIT AND GPL-3.0-only".to_owned()
        })
    );
}

#[test]
fn an_undetermined_licence_is_refused_as_undetermined() {
    let verdict =
        only(Rule::UndeterminedLicence).judge(key(), &licensed(Licence::Undetermined), NOW);
    assert_eq!(
        licence_shortfall(verdict),
        Some(LicenceShortfall::Undetermined)
    );
}

#[test]
fn an_expression_no_rule_can_read_is_refused_as_undetermined() {
    let verdict =
        only(Rule::UndeterminedLicence).judge(key(), &licensed(expression("MIT OR (")), NOW);
    assert_eq!(
        licence_shortfall(verdict),
        Some(LicenceShortfall::Undetermined)
    );
}

#[test]
fn a_refusal_by_another_rule_names_no_licence() {
    let verdict = only(Rule::SignatureRequired).judge(
        key(),
        &ArtefactFacts {
            signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            ..clean_facts()
        },
        NOW,
    );
    assert_eq!(licence_shortfall(verdict), None);
}

#[test]
fn a_licence_not_allowed_is_named_on_one_line_its_white_space_collapsed() {
    let verdict = only(Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    })
    .judge(
        key(),
        &licensed(expression("GPL-3.0-only OR\n\n\tGPL-2.0-only")),
        NOW,
    );
    assert_eq!(
        licence_shortfall(verdict),
        Some(LicenceShortfall::NotAllowed {
            expression: "GPL-3.0-only OR GPL-2.0-only".to_owned()
        })
    );
}

#[test]
fn a_licence_not_allowed_is_named_within_a_bound_marking_the_cut() {
    let long = vec!["GPL-3.0-only"; 2000].join(" OR ");
    let verdict = only(Rule::LicenceAllow {
        licences: licences(&["MIT"]),
    })
    .judge(key(), &licensed(expression(&long)), NOW);
    let Some(LicenceShortfall::NotAllowed { expression }) = licence_shortfall(verdict) else {
        panic!("a licence not allowed");
    };
    assert_eq!(
        (expression.chars().count(), expression.ends_with('…')),
        (LONGEST_EXPRESSION_KEPT + 1, true)
    );
}

const SBOM: &str = "sha256:7777777777777777777777777777777777777777777777777777777777777777";

fn signed_by_the_publisher() -> SupplySigner {
    SupplySigner::Identity {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
    }
}

/// An artefact Vauban could not read, standing on a signed SBOM claiming `components`, of which
/// `uncompared` were compared with no advisory.
fn supplied(components: u64, uncompared: u64) -> ArtefactFacts {
    ArtefactFacts {
        composition: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        supplied: Some(SupplyStanding::JudgedOn(SuppliedComposition {
            sbom: SBOM.to_owned(),
            signer: signed_by_the_publisher(),
            components,
            uncompared,
        })),
        ..clean_facts()
    }
}

fn composition_rule(refuses_partial: bool, accepts_signed_supply: bool) -> Policy {
    only(Rule::CompositionQuality {
        refuses_partial,
        accepts_signed_supply,
    })
}

fn supplied_of(verdict: Verdict) -> Option<SupplyStanding> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.supplied,
        _ => None,
    }
}

#[test]
fn an_artefact_vauban_could_not_read_is_compliant_on_a_signed_sbom_the_rule_accepts() {
    let verdict = composition_rule(true, true).judge(key(), &supplied(3, 0), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_composition_rule_not_accepting_signed_supply_refuses_the_artefact_though_an_sbom_stands_in() {
    let verdict = composition_rule(false, false).judge(key(), &supplied(3, 0), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_signed_sbom_with_components_not_compared_is_refused_as_partial_where_partial_is_refused() {
    let verdict = composition_rule(true, true).judge(key(), &supplied(3, 1), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_signed_sbom_with_components_not_compared_is_judged_on_the_rest_where_partial_is_not_refused() {
    let verdict = composition_rule(false, true).judge(key(), &supplied(3, 1), NOW);
    assert!(is_compliant(verdict));
}

#[test]
fn a_finding_on_a_signed_sbom_is_refused_naming_the_sbom_and_its_signer() {
    let facts = ArtefactFacts {
        findings: vec![finding("pkg:deb/debian/zlib1g@1.3", Severity::Critical)],
        ..supplied(3, 0)
    };
    let policy = policy_of(vec![
        authored(
            "known-composition",
            Rule::CompositionQuality {
                refuses_partial: false,
                accepts_signed_supply: true,
            },
        ),
        authored(
            "no-critical",
            Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        ),
    ]);
    let verdict = policy.judge(key(), &facts, NOW);
    assert_eq!(
        supplied_of(verdict),
        Some(SupplyStanding::JudgedOn(SuppliedComposition {
            sbom: SBOM.to_owned(),
            signer: signed_by_the_publisher(),
            components: 3,
            uncompared: 0,
        }))
    );
}

/// An artefact Vauban could not read, whose signed SBOM stands in for nothing as a licence rule
/// is in force.
fn supplied_without_licences() -> ArtefactFacts {
    ArtefactFacts {
        supplied: supplied(3, 0)
            .supplied
            .map(|standing| SupplyStanding::LicencesUnstated(standing.composition().clone())),
        ..supplied(3, 0)
    }
}

#[test]
fn an_artefact_whose_signed_sbom_states_no_licence_where_a_licence_rule_applies_is_refused() {
    let verdict = composition_rule(false, true).judge(key(), &supplied_without_licences(), NOW);
    assert_eq!(refusing_rule(verdict), Some("the-rule".to_owned()));
}

#[test]
fn a_refusal_whose_signed_sbom_states_no_licence_says_so_in_words() {
    let verdict = composition_rule(false, true).judge(key(), &supplied_without_licences(), NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("refused");
    };
    let explanation = denial.explanation().unwrap_or_default();
    assert!(
        explanation.contains(SBOM) && explanation.contains("states no licences"),
        "{explanation}"
    );
}

#[test]
fn a_refusal_for_unknown_components_says_a_licence_rule_keeps_the_sbom_from_standing_in() {
    let facts = ArtefactFacts {
        is_composed: false,
        ..supplied_without_licences()
    };
    let verdict = only(Rule::ComponentsKnown).judge(key(), &facts, NOW);
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("refused");
    };
    let explanation = denial.explanation().unwrap_or_default();
    assert!(
        explanation.contains(SBOM)
            && explanation.contains("by judging no licence, or by disabling this rule"),
        "{explanation}"
    );
}

#[test]
fn a_refusal_by_another_rule_is_not_explained_as_a_signed_sbom_stating_no_licence() {
    let policy = policy_of(vec![
        authored(
            "fresh-advisories",
            Rule::AdvisoryDataStaleness {
                maximum_age_hours: 48,
            },
        ),
        authored(
            "known-composition",
            Rule::CompositionQuality {
                refuses_partial: false,
                accepts_signed_supply: true,
            },
        ),
    ]);
    let facts = ArtefactFacts {
        advisories_refreshed_at: NOW - Duration::days(30),
        ..supplied_without_licences()
    };
    let Verdict::NonCompliant { denial, .. } = policy.judge(key(), &facts, NOW) else {
        panic!("refused");
    };
    assert_eq!(denial.explanation(), None);
}

#[test]
fn a_refusal_of_a_claimed_component_names_no_path_within_the_artefact() {
    let facts = ArtefactFacts {
        findings: vec![Finding {
            path: String::new(),
            ..finding("pkg:deb/debian/zlib1g@1.2.13", Severity::Critical)
        }],
        ..supplied(3, 0)
    };
    let policy = policy_of(vec![
        authored(
            "known-composition",
            Rule::CompositionQuality {
                refuses_partial: false,
                accepts_signed_supply: true,
            },
        ),
        authored(
            "no-critical",
            Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        ),
    ]);
    let Verdict::NonCompliant { denial, .. } = policy.judge(key(), &facts, NOW) else {
        panic!("refused");
    };
    assert_eq!(denial.path, None);
}

#[test]
fn a_policy_accepts_a_signed_sbom_where_its_composition_rule_does() {
    assert!(composition_rule(false, true).accepts_signed_supply());
}

#[test]
fn a_policy_accepts_no_signed_sbom_where_its_composition_rule_does_not() {
    assert!(!composition_rule(false, false).accepts_signed_supply());
}
