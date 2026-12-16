use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{CompositionQuality, Occurrence};

use super::{Severity, Waiver};

/// What policy judges an artefact by: facts derived from it, never its bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct ArtefactFacts {
    /// The artefact's digest, and the repository it is judged for.
    pub artefact: String,
    pub repository: String,
    /// The authority grants on that repository hang on: its own, or the declared one above it.
    pub authority: Uuid,
    /// Waivers that may cover its findings; each says which.
    pub waivers: Vec<Waiver>,
    pub composition: CompositionQuality,
    pub findings: Vec<Finding>,
    pub occurrences: Vec<Occurrence>,
    pub is_signature_verified: bool,
    pub provenance: Option<Provenance>,
    pub pushed_at: OffsetDateTime,
    pub advisories_refreshed_at: OffsetDateTime,
}

impl ArtefactFacts {
    /// When the earliest of the waivers suppressing one of its findings at `now` expires: what is
    /// judged of it holds no longer; none when no waiver suppresses any.
    pub fn waived_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        self.waivers
            .iter()
            .filter(|waiver| {
                self.findings.iter().any(|finding| {
                    waiver.covers(
                        &self.artefact,
                        &self.repository,
                        self.authority,
                        finding,
                        now,
                    )
                })
            })
            .map(|waiver| waiver.expires_at)
            .min()
    }
}

/// A match between a component of the artefact and an advisory.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub advisory: String,
    pub component: String,
    pub path: String,
    pub severity: Severity,
    pub score: Option<f64>,
    pub fixed_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub builder: String,
    pub source: String,
}
