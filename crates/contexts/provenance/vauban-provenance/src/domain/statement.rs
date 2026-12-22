use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use vauban_storage::contract::Digest;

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

/// The in-toto statement a sigstore bundle holds.
pub(super) struct Statement(Value);

impl Statement {
    pub fn in_bundle(bundle: &[u8]) -> Result<Self, UnreadableProvenance> {
        let unreadable = |reason: String| UnreadableProvenance::NotAnAttestation(reason);
        let bundle: Value =
            serde_json::from_slice(bundle).map_err(|error| unreadable(error.to_string()))?;
        let payload = bundle["dsseEnvelope"]["payload"]
            .as_str()
            .ok_or_else(|| unreadable("no DSSE envelope".to_owned()))?;
        let payload = STANDARD
            .decode(payload)
            .map_err(|error| unreadable(error.to_string()))?;
        serde_json::from_slice(&payload)
            .map(Self)
            .map_err(|error| unreadable(error.to_string()))
    }

    /// What it states of `subject`, one of the subjects it names, when it is of `predicate_type`.
    pub fn predicate(
        &self,
        predicate_type: &'static str,
        subject: &Digest,
    ) -> Result<&Value, UnreadableProvenance> {
        let stated = self.0["predicateType"].as_str().unwrap_or_default();
        if stated != predicate_type {
            return Err(UnreadableProvenance::OfAnotherKind(
                stated.to_owned(),
                predicate_type,
            ));
        }
        if !self.is_about(subject) {
            return Err(UnreadableProvenance::AboutAnotherArtefact);
        }
        Ok(&self.0["predicate"])
    }

    fn is_about(&self, subject: &Digest) -> bool {
        self.0["subject"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|named| named["digest"]["sha256"] == subject.encoded())
    }
}

pub(super) fn text(value: &Value, named: &'static str) -> Result<String, UnreadableProvenance> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(UnreadableProvenance::Incomplete(named))
}
