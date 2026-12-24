use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{CompositionQuality, Occurrence};
use vauban_intel::contract::{BaseScore, Scoring};
use vauban_provenance::contract::{ProvenanceRead, SignatureStanding};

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
    pub signature: SignatureStanding,
    /// The declared repository whose trust judged its signatures, by name, where it is known.
    pub trusted_by: Option<String>,
    /// The index whose signature counts for the artefact, where its own does not.
    pub signed_index: Option<String>,
    pub provenance: ProvenanceRead,
    /// The provenances of each index the repository holds listing the artefact.
    pub index_provenances: Vec<IndexProvenances>,
    pub aged_from: OffsetDateTime,
    pub advisories_refreshed_at: OffsetDateTime,
}

impl ArtefactFacts {
    /// Each of its findings, with the waiver that covers it at `now`, if one does.
    pub fn judged_findings(&self, now: OffsetDateTime) -> Vec<JudgedFinding> {
        self.findings
            .iter()
            .map(|finding| JudgedFinding {
                finding: finding.clone(),
                waived_by: self
                    .waivers
                    .iter()
                    .find(|waiver| {
                        waiver.covers(
                            &self.artefact,
                            &self.repository,
                            self.authority,
                            finding,
                            now,
                        )
                    })
                    .map(|waiver| waiver.id),
            })
            .collect()
    }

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

/// The provenances attached to an index, which count for the artefacts it lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexProvenances {
    pub index: String,
    pub provenance: ProvenanceRead,
}

/// A match between a component of the artefact and an advisory.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub advisory: String,
    pub component: String,
    pub path: String,
    pub severity: Severity,
    /// Whether its source states a severity; one it does not is counted as critical.
    pub is_severity_stated: bool,
    /// Whether its component's version could be compared with the advisory's range; where it could
    /// not, the advisory may affect it.
    pub is_version_compared: bool,
    pub scoring: Scoring,
    pub fixed_version: Option<String>,
}

impl Finding {
    /// The score a rule judges it by: what its advisory states, the highest where it states none,
    /// and none while it is not scored yet.
    pub fn score_as_stated(&self) -> Option<BaseScore> {
        match self.scoring {
            Scoring::Stated(score) => Some(score),
            Scoring::NoneStated => Some(BaseScore::HIGHEST),
            Scoring::NotScoredYet => None,
        }
    }
}

/// A finding as a verdict was judged on it, and the waiver that kept it from refusing, if one did.
#[derive(Debug, Clone, PartialEq)]
pub struct JudgedFinding {
    pub finding: Finding,
    pub waived_by: Option<Uuid>,
}
