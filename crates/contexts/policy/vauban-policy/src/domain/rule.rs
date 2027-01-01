use serde::{Deserialize, Serialize};
use vauban_intel::contract::BaseScore;

/// One member of the closed policy vocabulary: a tagged union, never an expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    SeverityThreshold {
        minimum: Severity,
    },
    ScoreThreshold {
        minimum: f64,
    },
    FixAvailable {
        minimum: Severity,
    },
    LicenceAllow {
        licences: Vec<String>,
    },
    LicenceDeny {
        licences: Vec<String>,
    },
    UndeterminedLicence,
    CompositionQuality {
        refuses_partial: bool,
        /// Whether an SBOM the repository trusts the signer of may stand in for a composition Vauban
        /// could not read.
        #[serde(default, skip_serializing_if = "is_off")]
        accepts_signed_supply: bool,
    },
    /// Refuses an artefact of a type nothing composes, unless a signed SBOM the repository trusts
    /// states its components.
    ComponentsKnown,
    SignatureRequired,
    ProvenanceRequired {
        builder: Option<String>,
        source: Option<String>,
    },
    ArtefactStaleness {
        maximum_age_days: u32,
    },
    AdvisoryDataStaleness {
        maximum_age_hours: u32,
    },
}

fn is_off(option: &bool) -> bool {
    !option
}

impl Rule {
    /// Whether judging under this rule reads the signatures or the provenance of an artefact.
    pub fn judges_attachments(&self) -> bool {
        matches!(
            self,
            Rule::SignatureRequired | Rule::ProvenanceRequired { .. }
        )
    }

    /// Whether judging under this rule reads an SBOM supplied for an artefact, and its signature.
    pub fn judges_supply(&self) -> bool {
        matches!(
            self,
            Rule::ComponentsKnown
                | Rule::CompositionQuality {
                    accepts_signed_supply: true,
                    ..
                }
        )
    }

    /// Whether judging under this rule reads the licences of an artefact's components.
    pub fn judges_licences(&self) -> bool {
        match self {
            Rule::LicenceAllow { .. } | Rule::LicenceDeny { .. } | Rule::UndeterminedLicence => {
                true
            }
            Rule::SeverityThreshold { .. }
            | Rule::ScoreThreshold { .. }
            | Rule::FixAvailable { .. }
            | Rule::CompositionQuality { .. }
            | Rule::ComponentsKnown
            | Rule::SignatureRequired
            | Rule::ProvenanceRequired { .. }
            | Rule::ArtefactStaleness { .. }
            | Rule::AdvisoryDataStaleness { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The severity a feed states, in OSV's words; one it does not state counts as critical,
    /// since refusing beats guessing.
    pub fn as_stated(stated: Option<&str>) -> Self {
        match stated.map(str::to_ascii_uppercase).as_deref() {
            Some("LOW") => Self::Low,
            Some("MODERATE" | "MEDIUM") => Self::Medium,
            Some("HIGH") => Self::High,
            _ => Self::Critical,
        }
    }

    /// The severity CVSS rates a base score.
    pub fn rated(score: BaseScore) -> Self {
        match score.value() {
            ..4.0 => Self::Low,
            ..7.0 => Self::Medium,
            ..9.0 => Self::High,
            _ => Self::Critical,
        }
    }
}
