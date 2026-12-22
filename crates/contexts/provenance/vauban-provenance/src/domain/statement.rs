use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use vauban_storage::contract::Digest;

use super::{InTotoStatement, names_each_field_once_in_either_spelling};

#[derive(Debug, thiserror::Error)]
pub enum UnreadableProvenance {
    #[error("not a sigstore bundle holding an in-toto statement: {0}")]
    NotAnAttestation(String),
    #[error("an attestation of {0}, not of {1}")]
    OfAnotherKind(String, &'static str),
    #[error("the attestation is about another artefact")]
    AboutAnotherArtefact,
    #[error("the attestation names no {0}")]
    Incomplete(&'static str),
    #[error("the verification it sums up did not pass")]
    NotPassed,
}

/// The in-toto statement a sigstore bundle holds, and what it states.
pub(super) struct Statement {
    about: InTotoStatement,
    predicate: Value,
}

impl Statement {
    pub fn in_bundle(bundle: &[u8]) -> Result<Self, UnreadableProvenance> {
        let unreadable = |reason: String| UnreadableProvenance::NotAnAttestation(reason);
        names_each_field_once_in_either_spelling(bundle)
            .map_err(|error| unreadable(error.to_string()))?;
        let bundle: Value =
            serde_json::from_slice(bundle).map_err(|error| unreadable(error.to_string()))?;
        let envelope = &bundle["dsseEnvelope"];
        let payload = envelope["payload"]
            .as_str()
            .ok_or_else(|| unreadable("no DSSE envelope".to_owned()))?;
        let payload = STANDARD
            .decode(payload)
            .map_err(|error| unreadable(error.to_string()))?;
        let payload_type = envelope["payloadType"].as_str().unwrap_or_default();
        let about = InTotoStatement::read(payload_type, &payload)
            .ok_or_else(|| unreadable("no in-toto statement".to_owned()))?;
        let mut statement: Value =
            serde_json::from_slice(&payload).map_err(|error| unreadable(error.to_string()))?;
        Ok(Self {
            about,
            predicate: statement["predicate"].take(),
        })
    }

    /// What it states of `subject`, one of the subjects it names, when it is of `predicate_type`.
    pub fn predicate(
        &self,
        predicate_type: &'static str,
        subject: &Digest,
    ) -> Result<&Value, UnreadableProvenance> {
        if self.about.predicate_type != predicate_type {
            return Err(UnreadableProvenance::OfAnotherKind(
                self.about.predicate_type.clone(),
                predicate_type,
            ));
        }
        if !self.about.is_about(subject) {
            return Err(UnreadableProvenance::AboutAnotherArtefact);
        }
        Ok(&self.predicate)
    }
}

pub(super) fn text(value: &Value, named: &'static str) -> Result<String, UnreadableProvenance> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(UnreadableProvenance::Incomplete(named))
}
