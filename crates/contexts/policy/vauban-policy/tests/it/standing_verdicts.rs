//! The verdict an artefact stands under is the one kept, or else the one judged for the read.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_identity_contract::Caller;
use vauban_policy::application::port::{
    ForeseeJudgement, Judgement, StandingVerdict, StandingVerdicts, VerdictCache,
    VerdictCacheError, VerdictKeys, VerdictKeysError,
};
use vauban_policy::application::{JudgingError, KeptOrForeseen};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError};
use vauban_storage::contract::Digest;

const REPOSITORY: &str = "team/app";
const AUTHORITY: Uuid = Uuid::from_u128(42);
const AGED_FROM: OffsetDateTime = datetime!(2026-11-01 09:00 UTC);

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn key() -> VerdictKey {
    VerdictKey {
        repository: REPOSITORY.to_owned(),
        artefact_digest: digest().to_string(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: 7,
        waiver_set_version: 2,
        signing_indexes: String::new(),
    }
}

struct CurrentKey;

impl VerdictKeys for CurrentKey {
    async fn current(&self, _: &str, _: Uuid, _: &Digest) -> Result<VerdictKey, VerdictKeysError> {
        Ok(key())
    }
}

struct Kept(Option<Verdict>);

impl VerdictCache for Kept {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(self.0.is_some())
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(self.0.clone())
    }

    async fn keep(
        &self,
        _: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        panic!("a read keeps no verdict");
    }
}

struct HeldIn(&'static str);

impl ArtefactPlacements for HeldIn {
    async fn readable(&self, _: &Caller, _: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        Ok(vec![Placement {
            repository: self.0.to_owned(),
            authority: AUTHORITY,
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            tags: Vec::new(),
            is_released: false,
            pushed_at: datetime!(2026-12-01 09:00 UTC),
            aged_from: AGED_FROM,
            package: None,
        }])
    }
}

/// Judges so, or cannot, and keeps when each artefact's age was counted from.
struct Judging(Option<Verdict>, Mutex<Vec<OffsetDateTime>>);

impl Judging {
    fn to(verdict: Option<Verdict>) -> Self {
        Self(verdict, Mutex::default())
    }

    fn asked(&self) -> Vec<OffsetDateTime> {
        self.1.lock().expect("an unpoisoned record").clone()
    }
}

impl ForeseeJudgement for &Judging {
    async fn foresee_judgement(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        aged_from: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Judgement, JudgingError> {
        self.1.lock().expect("an unpoisoned record").push(aged_from);
        let verdict = self.0.clone();
        Ok(Judgement {
            verdict: verdict.ok_or_else(|| JudgingError("an input cannot be read".into()))?,
            findings: Vec::new(),
            is_kept: false,
            signature: None,
            signed_index: None,
            supplied: None,
            provenance_index: None,
        })
    }
}

async fn standing(
    kept: Option<Verdict>,
    held_in: &'static str,
    judging: &Judging,
) -> Option<StandingVerdict> {
    let verdicts = KeptOrForeseen {
        keys: CurrentKey,
        cache: Kept(kept),
        placements: HeldIn(held_in),
        judging,
    };
    verdicts
        .standing_verdict(&Caller::anonymous(), REPOSITORY, AUTHORITY, &digest())
        .await
        .expect("the verdict can be told")
}

fn compliant() -> Verdict {
    Verdict::Compliant { key: key() }
}

#[tokio::test]
async fn a_verdict_kept_is_the_one_told_and_nothing_is_judged() {
    let judging = Judging::to(None);

    let standing = standing(Some(compliant()), REPOSITORY, &judging).await;

    let kept = StandingVerdict {
        verdict: compliant(),
        is_kept: true,
    };
    assert_eq!((standing, judging.asked()), (Some(kept), Vec::new()));
}

#[tokio::test]
async fn an_artefact_without_a_verdict_is_judged_there_and_then_by_the_age_it_has_there() {
    let judging = Judging::to(Some(compliant()));

    let standing = standing(None, REPOSITORY, &judging).await;

    let judged = StandingVerdict {
        verdict: compliant(),
        is_kept: false,
    };
    assert_eq!((standing, judging.asked()), (Some(judged), vec![AGED_FROM]));
}

#[tokio::test]
async fn an_artefact_no_longer_held_where_it_was_refused_is_not_judged() {
    let judging = Judging::to(Some(compliant()));

    let standing = standing(None, "team/elsewhere", &judging).await;

    assert_eq!((standing, judging.asked()), (None, Vec::new()));
}

#[tokio::test]
async fn an_artefact_still_being_evaluated_has_no_verdict_to_tell() {
    let judging = Judging::to(Some(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::FindingsNotMatched,
    }));

    assert_eq!(standing(None, REPOSITORY, &judging).await, None);
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_has_no_verdict_to_tell() {
    let judging = Judging::to(None);

    assert_eq!(standing(None, REPOSITORY, &judging).await, None);
}
