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
