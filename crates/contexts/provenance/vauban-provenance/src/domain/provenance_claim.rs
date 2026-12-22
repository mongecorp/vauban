use serde_json::Value;
use vauban_storage::contract::Digest;

use super::statement::{Statement, UnreadableProvenance, text};

const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
const GITHUB_ACTIONS_WORKFLOW: &str = "https://actions.github.io/buildtypes/workflow/v1";

/// Who built an artefact and from what, as a SLSA v1 provenance attached to it claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceClaim {
    pub builder: String,
    pub source: String,
}

impl ProvenanceClaim {
    /// The media type of the sigstore bundle cosign attests with.
    pub const BUNDLE_MEDIA_TYPE: &'static str = "application/vnd.dev.sigstore.bundle.v0.3+json";

    /// The provenance a sigstore bundle states about `subject`, one of the subjects it names.
    pub fn read(bundle: &[u8], subject: &Digest) -> Result<Self, UnreadableProvenance> {
        let statement = Statement::in_bundle(bundle)?;
        let predicate = statement.predicate(SLSA_PROVENANCE_V1, subject)?;
        Ok(Self {
            builder: text(&predicate["runDetails"]["builder"]["id"], "builder")?,
            source: source_of(&predicate["buildDefinition"])?,
        })
    }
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
