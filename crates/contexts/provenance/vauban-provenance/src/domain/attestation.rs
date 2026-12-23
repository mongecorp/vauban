//! What verifying an in-toto attestation over an artefact concludes, and what it is about.

use serde::Deserialize;
use std::collections::BTreeMap;
use vauban_storage::contract::Digest;

use super::{SignatureRefusal, Signer, names_each_field_once};

/// The in-toto payload type of a DSSE envelope.
const IN_TOTO: &str = "application/vnd.in-toto+json";
/// The most subjects a refusal names: it shows what a statement claims, before its signature is
/// checked.
pub const MOST_SUBJECTS_NAMED: usize = 8;
/// The most characters one named subject takes.
pub const LONGEST_SUBJECT_NAMED: usize = 200;

/// A statement a trusted signer made about an artefact: its predicate's type, and the statement
/// as signed, its predicate kept unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub signer: Signer,
    pub predicate_type: String,
    pub statement: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationVerdict {
    Verified(Attestation),
    Refused(SignatureRefusal),
}

/// The part of an in-toto statement read before its signature is trusted: what it is about and
/// what kind of claim it makes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    #[serde(rename = "subject")]
    subjects: Vec<Subject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Subject {
    #[serde(default)]
    name: Option<String>,
    digest: BTreeMap<String, String>,
}

impl InTotoStatement {
    /// The statement a DSSE envelope carries; none for another payload type or an unreadable one.
    pub fn read(payload_type: &str, payload: &[u8]) -> Option<Self> {
        if payload_type != IN_TOTO || names_each_field_once(payload).is_err() {
            return None;
        }
        serde_json::from_slice(payload).ok()
    }

    /// Whether one of its subjects is `artefact`, by its digest.
    pub fn is_about(&self, artefact: &Digest) -> bool {
        self.subjects.iter().any(|subject| {
            subject.digest.get("sha256").map(String::as_str) == Some(artefact.encoded())
        })
    }

    /// Its subject, when it names exactly one, by its SHA-256.
    pub fn only_subject(&self) -> Option<Digest> {
        let [subject] = self.subjects.as_slice() else {
            return None;
        };
        format!("sha256:{}", subject.digest.get("sha256")?)
            .parse()
            .ok()
    }

    /// The subjects it claims, before its signature is checked: as its name and digest, or its
    /// digest alone, at most [`MOST_SUBJECTS_NAMED`] of them, each bounded and printable.
    pub fn subjects_named(&self) -> Vec<String> {
        self.subjects
            .iter()
            .flat_map(|subject| {
                subject
                    .digest
                    .iter()
                    .map(|(algorithm, hex)| match &subject.name {
                        Some(name) => format!("{name}@{algorithm}:{hex}"),
                        None => format!("{algorithm}:{hex}"),
                    })
            })
            .take(MOST_SUBJECTS_NAMED)
            .map(|named| printable_within_bound(&named))
            .collect()
    }
}

fn printable_within_bound(claimed: &str) -> String {
    claimed
        .chars()
        .filter(|character| !character.is_control())
        .take(LONGEST_SUBJECT_NAMED)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMAGE: &str = "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";

    fn statement(subjects: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": subjects,
            "predicateType": "https://example.com/unread/v1",
            "predicate": {"anything": ["at", "all"]},
        }))
        .expect("JSON serialises")
    }

    fn image() -> Digest {
        IMAGE.parse().expect("a digest")
    }

    #[test]
    fn reads_the_predicate_type_of_any_statement() {
        let read = InTotoStatement::read(IN_TOTO, &statement(serde_json::json!([])));

        assert_eq!(
            read.map(|statement| statement.predicate_type),
            Some("https://example.com/unread/v1".to_owned())
        );
    }

    #[test]
    fn reads_no_statement_from_another_payload_type() {
        assert_eq!(
            InTotoStatement::read("text/plain", &statement(serde_json::json!([]))),
            None
        );
    }

    #[test]
    fn is_about_an_artefact_one_of_its_subjects_names_by_digest() {
        let subjects = serde_json::json!([
            {"name": "other", "digest": {"sha256": "00"}},
            {"digest": {"sha256": IMAGE.trim_start_matches("sha256:")}},
        ]);
        let read = InTotoStatement::read(IN_TOTO, &statement(subjects)).expect("a statement");

        assert!(read.is_about(&image()));
    }

    #[test]
    fn reads_no_statement_naming_a_digest_algorithm_twice() {
        let payload = br#"{"_type":"https://in-toto.io/Statement/v1",
            "subject":[{"digest":{"sha256":"aa","sha256":"bb"}}],
            "predicateType":"https://example.com/unread/v1"}"#;

        assert_eq!(InTotoStatement::read(IN_TOTO, payload), None);
    }

    #[test]
    fn reads_a_statement_whose_predicate_names_a_field_in_two_spellings() {
        let payload = br#"{"_type":"https://in-toto.io/Statement/v1",
            "subject":[{"digest":{"sha256":"aa"}}],
            "predicateType":"https://example.com/unread/v1",
            "predicate":{"env":{"http_proxy":"a","HTTP_PROXY":"b"}}}"#;

        assert!(InTotoStatement::read(IN_TOTO, payload).is_some());
    }

    #[test]
    fn names_no_more_subjects_than_a_refusal_shows() {
        let subjects: Vec<serde_json::Value> = (0..100)
            .map(|at| serde_json::json!({"digest": {"sha256": format!("{at:064x}")}}))
            .collect();
        let read = InTotoStatement::read(IN_TOTO, &statement(serde_json::json!(subjects)))
            .expect("a statement");

        assert_eq!(read.subjects_named().len(), MOST_SUBJECTS_NAMED);
    }

    #[test]
    fn names_a_subject_within_its_bound_and_without_control_characters() {
        let name = format!("\u{1b}[31mred{}", "x".repeat(1000));
        let subjects = serde_json::json!([{"name": name, "digest": {"sha256": "aa"}}]);
        let read = InTotoStatement::read(IN_TOTO, &statement(subjects)).expect("a statement");

        let named = read.subjects_named();
        assert!(named[0].chars().count() <= LONGEST_SUBJECT_NAMED && !named[0].contains('\u{1b}'));
    }

    #[test]
    fn names_each_subject_by_its_name_and_digest() {
        let subjects = serde_json::json!([
            {"name": "ghcr.io/acme/app", "digest": {"sha256": "aa"}},
            {"digest": {"sha256": "bb"}},
        ]);
        let read = InTotoStatement::read(IN_TOTO, &statement(subjects)).expect("a statement");

        assert_eq!(
            read.subjects_named(),
            ["ghcr.io/acme/app@sha256:aa", "sha256:bb"]
        );
    }
}
