//! When an artefact's findings change, it is judged again in each repository that enforces policy
//! and holds it, and nowhere else.

use std::sync::Mutex;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::{JudgeArtefact, JudgeWhereEnforced};
use vauban_policy::application::{JudgingError, Rejudged, WhereEnforcedJudging};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_registry::contract::{EnforcedHoldings, Holding, HoldingCursor, HoldingsError};
use vauban_storage::contract::Digest;

use crate::judged_later::JudgedLater;

fn digest(byte: &str) -> Digest {
    format!("sha256:{}", byte.repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn held(repository: &str, digest: Digest) -> Holding {
    Holding {
        digest,
        repository: repository.to_owned(),
        authority: Uuid::nil(),
        is_released: false,
        aged_from: OffsetDateTime::UNIX_EPOCH,
    }
}

/// What repositories that enforce policy hold.
struct Enforced(Vec<Holding>);

impl EnforcedHoldings for Enforced {
    async fn enforced_after(
        &self,
        _: Option<&HoldingCursor>,
        _: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        unreachable!("a change to findings reads holdings by artefact")
    }

    async fn enforced_in(
        &self,
        _: &str,
        _: Option<&HoldingCursor>,
        _: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(Vec::new())
    }

    async fn enforced_holding(&self, digest: &str) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| holding.digest.to_string() == digest)
            .cloned()
            .collect())
    }
}

/// Judges every artefact but `unreadable`, remembering where it was asked to.
#[derive(Default)]
struct Judge {
    unreadable: Option<Digest>,
    asked: Mutex<Vec<(String, Digest)>>,
}

impl JudgeArtefact for Judge {
    async fn judge(
        &self,
        repository: &str,
        _: Uuid,
        digest: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.asked
            .lock()
            .expect("no test thread panics holding the judge")
            .push((repository.to_owned(), digest.clone()));
        if self.unreadable.as_ref() == Some(digest) {
            return Err(JudgingError("down".into()));
        }
        Ok(Verdict::Unevaluable {
            key: VerdictKey {
                repository: repository.to_owned(),
                artefact_digest: digest.to_string(),
                artefact_facts_version: 1,
                matched_facts_version: 1,
                provenance_revision: 0,
                policy_version: 1,
                advisory_set_version: 1,
                waiver_set_version: 1,
                signing_indexes: String::new(),
            },
            reason: UnevaluableReason::CompositionUnknown,
        })
    }
}

fn changed(digests: &[&Digest]) -> Vec<String> {
    digests.iter().map(ToString::to_string).collect()
}

fn asked(judging: &WhereEnforcedJudging<Enforced, Judge, JudgedLater>) -> Vec<(String, Digest)> {
    judging
        .judging
        .asked
        .lock()
        .expect("no test thread panics holding the judge")
        .clone()
}

#[tokio::test]
async fn a_changed_artefact_is_judged_in_each_repository_that_enforces_policy_and_holds_it() {
    let (changed_one, other) = (digest("aa"), digest("bb"));
    let judging = WhereEnforcedJudging {
        holdings: Enforced(vec![
            held("team/app", changed_one.clone()),
            held("team/web", changed_one.clone()),
            held("team/app", other),
        ]),
        judging: Judge::default(),
        unjudged: JudgedLater::default(),
    };

    judging
        .judge_where_enforced(&changed(&[&changed_one]), OffsetDateTime::now_utc())
        .await
        .expect("the holdings are readable");

    assert_eq!(
        asked(&judging),
        vec![
            ("team/app".to_owned(), changed_one.clone()),
            ("team/web".to_owned(), changed_one)
        ]
    );
}

#[tokio::test]
async fn an_artefact_no_repository_that_enforces_policy_holds_is_not_judged() {
    let judging = WhereEnforcedJudging {
        holdings: Enforced(vec![]),
        judging: Judge::default(),
        unjudged: JudgedLater::default(),
    };

    let judged = judging
        .judge_where_enforced(&changed(&[&digest("cc")]), OffsetDateTime::now_utc())
        .await
        .expect("the holdings are readable");

    assert_eq!(
        judged,
        Rejudged {
            judged: 0,
            unjudged: 0
        }
    );
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_is_left_for_later_and_the_others_judged() {
    let (unreadable, readable) = (digest("dd"), digest("ee"));
    let judging = WhereEnforcedJudging {
        holdings: Enforced(vec![
            held("team/app", unreadable.clone()),
            held("team/app", readable.clone()),
        ]),
        judging: Judge {
            unreadable: Some(unreadable.clone()),
            ..Judge::default()
        },
        unjudged: JudgedLater::default(),
    };

    let judged = judging
        .judge_where_enforced(
            &changed(&[&unreadable, &readable]),
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("the holdings are readable");

    assert_eq!(
        judged,
        Rejudged {
            judged: 1,
            unjudged: 1
        }
    );
    assert_eq!(judging.unjudged.artefacts(), [unreadable.to_string()]);
}
