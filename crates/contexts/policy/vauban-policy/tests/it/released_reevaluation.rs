//! After a sync's delta, the released artefacts whose findings changed are judged at once, and
//! those that became non-compliant are kept as a set to review.

use std::collections::HashMap;
use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{
    BecameNonCompliant, JudgeArtefact, Reevaluations, ReevaluationsError,
};
use vauban_policy::application::{JudgingError, Rejudged, reevaluate_released};
use vauban_policy::domain::{Denial, UnevaluableReason, Verdict, VerdictKey};
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

use crate::judged_later::JudgedLater;

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);
const AUTHORITY: Uuid = Uuid::from_u128(7);
const ADVISORY_SET: i64 = 12;

fn released(name: &str) -> Holding {
    Holding {
        repository: "releases/app".to_owned(),
        authority: AUTHORITY,
        is_released: true,
        digest: format!("sha256:{:0>64}", name)
            .parse::<Digest>()
            .expect("a digest"),
        aged_from: PUSHED_AT,
    }
}

fn key(artefact: &Holding) -> VerdictKey {
    VerdictKey {
        repository: artefact.repository.clone(),
        artefact_digest: artefact.digest.to_string(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: ADVISORY_SET,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

fn refused(artefact: &Holding) -> Verdict {
    Verdict::NonCompliant {
        key: key(artefact),
        denial: Box::new(Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            NOW,
        )),
    }
}

/// Judges each artefact as the test says, remembering what it was asked.
#[derive(Default)]
struct Judge {
    verdicts: HashMap<String, Verdict>,
    asked: Mutex<Vec<(String, Uuid, String, OffsetDateTime)>>,
}

impl Judge {
    fn judging(artefact: &Holding, verdict: Verdict) -> Self {
        Self {
            verdicts: HashMap::from([(artefact.digest.to_string(), verdict)]),
            ..Self::default()
        }
    }
}

impl JudgeArtefact for Judge {
    async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.asked.lock().expect("an unpoisoned judge").push((
            repository.to_owned(),
            authority,
            digest.to_string(),
            pushed_at,
        ));
        self.verdicts
            .get(&digest.to_string())
            .cloned()
            .ok_or_else(|| JudgingError("an input could not be read".into()))
    }
}

/// The verdict each artefact had under an earlier advisory set, and what became of it now.
#[derive(Default)]
struct Kept {
    was_non_compliant: HashMap<String, bool>,
    became: Mutex<Vec<BecameNonCompliant>>,
}

impl Kept {
    fn before(artefact: &Holding, was_non_compliant: bool) -> Self {
        Self {
            was_non_compliant: HashMap::from([(artefact.digest.to_string(), was_non_compliant)]),
            ..Self::default()
        }
    }

    fn became(&self) -> Vec<String> {
        self.became
            .lock()
            .expect("an unpoisoned record")
            .iter()
            .map(|became| became.artefact_digest.clone())
            .collect()
    }
}

impl Reevaluations for Kept {
    async fn were_non_compliant_before(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<bool>>, ReevaluationsError> {
        assert!(
            keys.iter()
                .all(|key| key.advisory_set_version == ADVISORY_SET),
            "asked before the set judged now"
        );
        Ok(keys
            .iter()
            .map(|key| self.was_non_compliant.get(&key.artefact_digest).copied())
            .collect())
    }

    async fn became_non_compliant(
        &self,
        became: &[BecameNonCompliant],
    ) -> Result<(), ReevaluationsError> {
        self.became
            .lock()
            .expect("an unpoisoned record")
            .extend_from_slice(became);
        Ok(())
    }

    async fn became_under(&self, _: i64) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        unreachable!("the released pass keeps the set, it does not read it")
    }
}

#[tokio::test]
async fn a_released_artefact_compliant_before_and_refused_now_became_non_compliant() {
    let artefact = released("a");
    let kept = Kept::before(&artefact, false);

    reevaluate_released(
        &Judge::judging(&artefact, refused(&artefact)),
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert_eq!(kept.became(), vec![artefact.digest.to_string()]);
}

#[tokio::test]
async fn the_set_names_the_advisory_set_the_refusal_and_the_authority() {
    let artefact = released("a");
    let kept = Kept::before(&artefact, false);
    let verdict = refused(&artefact);
    let Verdict::NonCompliant { denial, .. } = &verdict else {
        unreachable!("a refusal")
    };
    let reference = denial.reference.clone();

    reevaluate_released(
        &Judge::judging(&artefact, verdict),
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    let became = kept.became.lock().expect("an unpoisoned record")[0].clone();
    assert_eq!(
        (
            became.advisory_set,
            became.repository,
            became.authority,
            became.denial
        ),
        (ADVISORY_SET, artefact.repository, AUTHORITY, reference)
    );
}

#[tokio::test]
async fn an_artefact_refused_before_did_not_become_non_compliant() {
    let artefact = released("a");
    let kept = Kept::before(&artefact, true);

    reevaluate_released(
        &Judge::judging(&artefact, refused(&artefact)),
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert!(kept.became().is_empty());
}

#[tokio::test]
async fn an_artefact_with_no_earlier_verdict_is_not_said_to_have_become_non_compliant() {
    let artefact = released("a");
    let kept = Kept::default();

    reevaluate_released(
        &Judge::judging(&artefact, refused(&artefact)),
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert!(kept.became().is_empty());
}

#[tokio::test]
async fn an_artefact_compliant_now_did_not_become_non_compliant() {
    let artefact = released("a");
    let kept = Kept::before(&artefact, false);
    let judge = Judge::judging(
        &artefact,
        Verdict::Compliant {
            key: key(&artefact),
        },
    );

    reevaluate_released(
        &judge,
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert!(kept.became().is_empty());
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_now_did_not_become_non_compliant() {
    let artefact = released("a");
    let kept = Kept::before(&artefact, false);
    let judge = Judge::judging(
        &artefact,
        Verdict::Unevaluable {
            key: key(&artefact),
            reason: UnevaluableReason::CompositionUnknown,
        },
    );

    reevaluate_released(
        &judge,
        &kept,
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert!(kept.became().is_empty());
}

#[tokio::test]
async fn judges_each_artefact_under_its_repository_authority_and_push_time() {
    let artefact = released("a");
    let judge = Judge::judging(
        &artefact,
        Verdict::Compliant {
            key: key(&artefact),
        },
    );

    reevaluate_released(
        &judge,
        &Kept::default(),
        &JudgedLater::default(),
        std::slice::from_ref(&artefact),
        NOW,
    )
    .await
    .expect("every input is readable");

    assert_eq!(
        *judge.asked.lock().expect("an unpoisoned judge"),
        vec![(
            artefact.repository.clone(),
            AUTHORITY,
            artefact.digest.to_string(),
            PUSHED_AT
        )]
    );
}

#[tokio::test]
async fn an_artefact_whose_inputs_cannot_be_read_is_left_for_later_and_the_rest_go_on() {
    let unreadable = released("a");
    let artefact = released("b");
    let kept = Kept::before(&artefact, false);
    let judge = Judge::judging(&artefact, refused(&artefact));

    let later = JudgedLater::default();

    let rejudged = reevaluate_released(
        &judge,
        &kept,
        &later,
        &[unreadable.clone(), artefact.clone()],
        NOW,
    )
    .await
    .expect("the record is readable");

    assert_eq!(
        (rejudged, kept.became()),
        (
            Rejudged {
                judged: 1,
                unjudged: 1
            },
            vec![artefact.digest.to_string()]
        )
    );
    assert_eq!(later.artefacts(), [unreadable.digest.to_string()]);
}
