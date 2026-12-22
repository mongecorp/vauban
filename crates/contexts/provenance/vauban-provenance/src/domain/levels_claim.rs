use vauban_storage::contract::Digest;

use super::statement::{Statement, UnreadableProvenance, text};

const VERIFICATION_SUMMARY_V1: &str = "https://slsa.dev/verification_summary/v1";

/// The SLSA levels a verification summary attached to an artefact claims for it, and who issued
/// the summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelsClaim {
    pub verifier: String,
    /// As the summary spells them, in its order.
    pub levels: Vec<String>,
}

impl LevelsClaim {
    /// The levels a sigstore bundle's summary states for `subject`, one of the subjects it names.
    pub fn read(bundle: &[u8], subject: &Digest) -> Result<Self, UnreadableProvenance> {
        let statement = Statement::in_bundle(bundle)?;
        let summary = statement.predicate(VERIFICATION_SUMMARY_V1, subject)?;
        if summary["verificationResult"] != "PASSED" {
            return Err(UnreadableProvenance::NotPassed);
        }
        let levels = summary["verifiedLevels"]
            .as_array()
            .filter(|levels| !levels.is_empty())
            .ok_or(UnreadableProvenance::Incomplete("level"))?
            .iter()
            .map(|level| text(level, "level"))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            verifier: text(&summary["verifier"]["id"], "verifier")?,
            levels,
        })
    }
}
