use serde::{Deserialize, Serialize};

/// One member of the closed vocabulary of VFR-16: a tagged union, never an expression (VADR-005).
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
    },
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
    /// since refusing beats guessing (SAD §1.2).
    pub fn as_stated(stated: Option<&str>) -> Self {
        match stated.map(str::to_ascii_uppercase).as_deref() {
            Some("LOW") => Self::Low,
            Some("MODERATE" | "MEDIUM") => Self::Medium,
            Some("HIGH") => Self::High,
            _ => Self::Critical,
        }
    }
}
