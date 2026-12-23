use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity_contract::Caller;
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::port::{
    ForeseeJudgement, StandingVerdict, StandingVerdicts, StandingVerdictsError, VerdictCache,
    VerdictKeys,
};

/// The verdict kept for an artefact, or else the one judged now where the artefact is held, which is
/// kept nowhere.
pub struct KeptOrForeseen<K, C, P, J> {
    pub keys: K,
    pub cache: C,
    pub placements: P,
    pub judging: J,
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> StandingVerdictsError {
    StandingVerdictsError(Box::new(error))
}

impl<K, C, P, J> StandingVerdicts for KeptOrForeseen<K, C, P, J>
where
    K: VerdictKeys,
    C: VerdictCache,
    P: ArtefactPlacements,
    J: ForeseeJudgement,
{
    async fn standing_verdict(
        &self,
        caller: &Caller,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
    ) -> Result<Option<StandingVerdict>, StandingVerdictsError> {
        let key = self.keys.current(repository, authority, digest).await;
        let kept = self.cache.find(&key.map_err(unavailable)?).await;
        if let Some(verdict) = kept.map_err(unavailable)? {
            return Ok(Some(StandingVerdict {
                verdict,
                is_kept: true,
            }));
        }
        let readable = self.placements.readable(caller, digest).await;
        let held = readable
            .map_err(unavailable)?
            .into_iter()
            .find(|placement| placement.repository == repository);
        let Some(held) = held else {
            return Ok(None);
        };
        let now = OffsetDateTime::now_utc();
        let foreseen = self
            .judging
            .foresee_judgement(repository, authority, digest, held.aged_from, now)
            .await;
        let foreseen = match foreseen {
            Ok(foreseen) if !foreseen.verdict.is_awaiting_evaluation() => foreseen,
            Ok(_) => return Ok(None),
            Err(error) => {
                tracing::warn!(%error, %digest, "an artefact could not be judged for the denial read");
                return Ok(None);
            }
        };
        Ok(Some(StandingVerdict {
            verdict: foreseen.verdict,
            is_kept: foreseen.is_kept,
        }))
    }
}
