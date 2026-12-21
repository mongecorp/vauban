use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use vauban_storage::contract::Digest;

const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
const GITHUB_ACTIONS_WORKFLOW: &str = "https://actions.github.io/buildtypes/workflow/v1";

/// Who built an artefact and from what, as a SLSA v1 provenance attached to it claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceClaim {
    pub builder: String,
    pub source: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UnreadableProvenance {
    #[error("not a sigstore bundle holding an in-toto statement: {0}")]
    NotAnAttestation(String),
    #[error("an attestation of {0}, not of SLSA v1 provenance")]
    NotSlsaProvenance(String),
    #[error("the provenance is about another artefact")]
    AboutAnotherArtefact,
    #[error("the provenance names no {0}")]
    Incomplete(&'static str),
}

impl ProvenanceClaim {
    /// The media type of the sigstore bundle cosign attests with.
    pub const BUNDLE_MEDIA_TYPE: &'static str = "application/vnd.dev.sigstore.bundle.v0.3+json";

    /// The provenance a sigstore bundle states about `subject`, one of the subjects it names.
    pub fn read(bundle: &[u8], subject: &Digest) -> Result<Self, UnreadableProvenance> {
        let statement = statement_in(bundle)?;
        let predicate_type = statement["predicateType"].as_str().unwrap_or_default();
        if predicate_type != SLSA_PROVENANCE_V1 {
            return Err(UnreadableProvenance::NotSlsaProvenance(
                predicate_type.to_owned(),
            ));
        }
        if !is_about(&statement, subject) {
            return Err(UnreadableProvenance::AboutAnotherArtefact);
        }
        let predicate = &statement["predicate"];
        Ok(Self {
            builder: text(&predicate["runDetails"]["builder"]["id"], "builder")?,
            source: source_of(&predicate["buildDefinition"])?,
        })
    }
}

fn statement_in(bundle: &[u8]) -> Result<Value, UnreadableProvenance> {
    let unreadable = |reason: String| UnreadableProvenance::NotAnAttestation(reason);
    let bundle: Value =
        serde_json::from_slice(bundle).map_err(|error| unreadable(error.to_string()))?;
    let payload = bundle["dsseEnvelope"]["payload"]
        .as_str()
        .ok_or_else(|| unreadable("no DSSE envelope".to_owned()))?;
    let payload = STANDARD
        .decode(payload)
        .map_err(|error| unreadable(error.to_string()))?;
    serde_json::from_slice(&payload).map_err(|error| unreadable(error.to_string()))
}

fn is_about(statement: &Value, subject: &Digest) -> bool {
    let wanted = subject.to_string();
    let wanted = wanted.trim_start_matches("sha256:");
    statement["subject"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|named| named["digest"]["sha256"] == wanted)
}

/// A GitHub Actions build names its repository and ref; any other, its first resolved dependency.
fn source_of(build: &Value) -> Result<String, UnreadableProvenance> {
    if build["buildType"] != GITHUB_ACTIONS_WORKFLOW {
        return text(&build["resolvedDependencies"][0]["uri"], "source");
    }
    let workflow = &build["externalParameters"]["workflow"];
    let repository = text(&workflow["repository"], "source repository")?;
    let reference = text(&workflow["ref"], "source ref")?;
    Ok(format!("git+{repository}@{reference}"))
}

fn text(value: &Value, named: &'static str) -> Result<String, UnreadableProvenance> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(UnreadableProvenance::Incomplete(named))
}
