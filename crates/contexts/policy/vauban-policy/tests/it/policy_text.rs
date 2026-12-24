use std::collections::BTreeSet;

use time::OffsetDateTime;
use time::macros::datetime;
use vauban_policy::domain::{AuthoredRule, InvalidPolicy, Policy, Rule, Severity};

const ALICE_AT: OffsetDateTime = datetime!(2026-12-01 09:00 UTC);
const BOB_AT: OffsetDateTime = datetime!(2026-12-05 14:00 UTC);

fn rule(id: &str, rule: Rule) -> AuthoredRule {
    AuthoredRule {
        id: id.to_owned(),
        rule,
        author: "alice".to_owned(),
        modified_at: ALICE_AT,
        disabled_for: vec![],
    }
}

fn policy() -> Policy {
    Policy::new(vec![
        rule(
            "worst-findings",
            Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        ),
        rule("signed", Rule::SignatureRequired),
        rule(
            "built-by-ci",
            Rule::ProvenanceRequired {
                builder: Some("https://github.com/actions/runner".to_owned()),
                source: None,
            },
        ),
    ])
    .expect("distinct rule identifiers")
}

fn imported_by_bob(text: &str) -> Result<Policy, InvalidPolicy> {
    policy().import(text, "bob", BOB_AT)
}

#[test]
fn exported_text_imports_back_to_the_same_text() {
    let text = policy().to_text();
    assert_eq!(imported_by_bob(&text).unwrap().to_text(), text);
}

#[test]
fn importing_unchanged_text_changes_nothing() {
    let text = policy().to_text();
    assert_eq!(imported_by_bob(&text).unwrap(), policy());
}

#[test]
fn importing_a_changed_rule_makes_the_importer_its_author() {
    let text = policy().to_text().replace("critical", "high");
    let imported = imported_by_bob(&text).unwrap();
    assert_eq!(
        imported.rules()[0],
        AuthoredRule {
            id: "worst-findings".to_owned(),
            rule: Rule::SeverityThreshold {
                minimum: Severity::High,
            },
            author: "bob".to_owned(),
            modified_at: BOB_AT,
            disabled_for: vec![],
        }
    );
}

#[test]
fn importing_a_changed_rule_keeps_the_authors_of_the_others() {
    let text = policy().to_text().replace("critical", "high");
    let imported = imported_by_bob(&text).unwrap();
    assert_eq!(imported.rules()[1..], policy().rules()[1..]);
}

#[test]
fn an_author_written_in_the_text_is_not_taken_from_it() {
    let text = policy().to_text().replace("alice", "mallory");
    assert_eq!(imported_by_bob(&text).unwrap(), policy());
}

#[test]
fn the_order_of_the_rules_is_the_order_of_the_text() {
    let reordered = Policy::new(vec![
        policy().rules()[1].clone(),
        policy().rules()[0].clone(),
    ])
    .expect("distinct rule identifiers");
    let imported = imported_by_bob(&reordered.to_text()).unwrap();
    assert_eq!(imported.rules()[0].id, "signed");
}

#[test]
fn refuses_a_rule_of_no_known_kind() {
    let text = policy()
        .to_text()
        .replace("\"signature_required\"", "\"signature_wished\"");
    assert!(matches!(
        imported_by_bob(&text),
        Err(InvalidPolicy::Unreadable(_))
    ));
}

#[test]
fn refuses_a_misspelt_constraint_rather_than_dropping_it() {
    let text = policy().to_text().replace("builder", "bulder");
    assert!(matches!(
        imported_by_bob(&text),
        Err(InvalidPolicy::Unreadable(_))
    ));
}

#[test]
fn refuses_two_rules_under_one_identifier() {
    let text = policy()
        .to_text()
        .replace("\"signed\"", "\"worst-findings\"");
    assert!(matches!(
        imported_by_bob(&text),
        Err(InvalidPolicy::DuplicateRule(id)) if id == "worst-findings"
    ));
}

#[test]
fn disabling_a_rule_for_a_repository_is_a_change_signed_by_the_importer() {
    let text = policy().to_text().replace(
        "id = \"signed\"",
        "id = \"signed\"\ndisabled_for = [\"team/sandbox\"]",
    );
    let imported = imported_by_bob(&text).unwrap();
    assert_eq!(
        (
            imported.rules()[1].author.as_str(),
            &imported.rules()[1].disabled_for
        ),
        ("bob", &vec!["team/sandbox".to_owned()])
    );
}

#[test]
fn says_on_which_line_and_column_a_text_cannot_be_read_and_why() {
    assert_eq!(
        Policy::from_kept_text("rules = 3").map(|_| ()),
        Err(InvalidPolicy::Unreadable(
            "line 1, column 9: invalid type: integer `3`, expected a sequence".to_owned()
        ))
    );
}

#[test]
fn counts_the_column_in_characters_as_an_editor_shows_it() {
    assert_eq!(
        Policy::from_kept_text("é = 1 rules = 3").map(|_| ()),
        Err(InvalidPolicy::Unreadable(
            "line 1, column 13: unexpected key or value, expected newline, `#`".to_owned()
        ))
    );
}

const README: &str = include_str!("../../../../../../README.md");

const EVERY_KIND: [&str; 12] = [
    "severity_threshold",
    "score_threshold",
    "fix_available",
    "licence_allow",
    "licence_deny",
    "undetermined_licence",
    "composition_quality",
    "components_known",
    "signature_required",
    "provenance_required",
    "artefact_staleness",
    "advisory_data_staleness",
];

/// The README's `toml` blocks, one after the other, as a person pastes them into a policy.
fn readme_examples() -> String {
    let mut examples = String::new();
    let mut is_inside = false;
    for line in README.lines() {
        match line {
            "```toml" => is_inside = true,
            "```" => is_inside = false,
            _ if is_inside => examples.push_str(&format!("{line}\n")),
            _ => {}
        }
    }
    examples
}

fn kind_of(rule: &AuthoredRule) -> String {
    serde_json::to_value(&rule.rule).unwrap()["kind"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn the_readme_s_policy_examples_read_as_one_policy() {
    assert_eq!(imported_by_bob(&readme_examples()).map(|_| ()), Ok(()));
}

#[test]
fn the_readme_shows_every_kind_of_rule() {
    let imported = imported_by_bob(&readme_examples()).unwrap();
    let shown: BTreeSet<String> = imported.rules().iter().map(kind_of).collect();
    assert_eq!(shown, BTreeSet::from(EVERY_KIND.map(str::to_owned)));
}

#[test]
fn the_readme_s_first_policy_example_refuses_on_the_severity_of_an_advisory() {
    let imported = imported_by_bob(&readme_examples()).unwrap();
    assert_eq!(kind_of(&imported.rules()[0]), "severity_threshold");
}

#[test]
fn refuses_a_kept_text_whose_rule_names_no_author_naming_the_rule() {
    let kept = policy().to_text().replacen("author = \"alice\"\n", "", 1);

    assert_eq!(
        Policy::from_kept_text(&kept).map(|_| ()),
        Err(InvalidPolicy::Unreadable(
            "the kept rule `worst-findings` names no author or date".to_owned()
        ))
    );
}

const COMPOSITION_RULE: &str = r#"[[rules]]
id = "complete-composition"
author = "alice"
modified_at = "2026-12-01T09:00:00Z"
rule = { kind = "composition_quality", refuses_partial = true }
"#;

fn composition_rule_reading(text: &str) -> Rule {
    Policy::from_kept_text(text)
        .expect("a readable policy")
        .rules()[0]
        .rule
        .clone()
}

#[test]
fn a_composition_rule_not_stating_accepts_signed_supply_accepts_none() {
    assert_eq!(
        composition_rule_reading(COMPOSITION_RULE),
        Rule::CompositionQuality {
            refuses_partial: true,
            accepts_signed_supply: false,
        }
    );
}

#[test]
fn a_composition_rule_reads_accepts_signed_supply() {
    let text = COMPOSITION_RULE.replace(
        "refuses_partial = true",
        "refuses_partial = true, accepts_signed_supply = true",
    );
    assert_eq!(
        composition_rule_reading(&text),
        Rule::CompositionQuality {
            refuses_partial: true,
            accepts_signed_supply: true,
        }
    );
}

#[test]
fn a_composition_rule_not_accepting_signed_supply_is_written_as_before_the_option() {
    let text = Policy::from_kept_text(COMPOSITION_RULE)
        .expect("a readable policy")
        .to_text();
    assert!(!text.contains("accepts_signed_supply"), "{text}");
}

#[test]
fn refuses_an_option_the_composition_rule_does_not_know_rather_than_judging_without_it() {
    let text = COMPOSITION_RULE.replace(
        "refuses_partial = true",
        "refuses_partial = true, accepts_unsigned_supply = true",
    );
    assert!(matches!(
        Policy::from_kept_text(&text),
        Err(InvalidPolicy::Unreadable(_))
    ));
}
