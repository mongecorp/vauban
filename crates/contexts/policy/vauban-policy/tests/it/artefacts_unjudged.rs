//! What a re-judging could not judge is judged by a delivery of its own, which fails until every
//! artefact is.

use std::sync::Mutex;

use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_outbox::Handler;
use vauban_policy::application::port::{JudgeWhereEnforced, ReevaluateReleased, UnjudgedArtefacts};
use vauban_policy::application::{Rejudged, RejudgingError};
use vauban_policy::infrastructure::ArtefactsUnjudgedHandler;
use vauban_policy::infrastructure::postgres::PostgresUnjudgedArtefacts;
use vauban_policy_contract::{ARTEFACTS_UNJUDGED, ArtefactsUnjudged};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// Judges what it is asked to, all but `unjudged` of it.
#[derive(Default)]
struct Judging {
    unjudged: usize,
    asked: Mutex<Vec<String>>,
}

impl Judging {
    fn rejudged(&self, artefacts: &[String]) -> Rejudged {
        let mut asked = self.asked.lock().expect("not poisoned");
        asked.extend_from_slice(artefacts);
        Rejudged {
            judged: artefacts.len() - self.unjudged,
            unjudged: self.unjudged,
        }
    }
}

impl JudgeWhereEnforced for &Judging {
    async fn judge_where_enforced(
        &self,
        artefacts: &[String],
        _: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        Ok(self.rejudged(artefacts))
    }
}

impl ReevaluateReleased for &Judging {
    async fn reevaluate_released_among(
        &self,
        artefacts: &[String],
        _: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        Ok(self.rejudged(artefacts))
    }
}

/// Whether a delivery of one artefact is done with, by the judging of each half.
async fn is_delivered(enforced: &Judging, released: &Judging) -> bool {
    ArtefactsUnjudgedHandler::new(enforced, released)
        .handle(&json!({ "artefacts": ["sha256:1"] }))
        .await
        .is_ok()
}

#[tokio::test]
async fn what_could_not_be_judged_is_judged_where_policy_is_enforced_and_where_it_is_released() {
    let (enforced, released) = (Judging::default(), Judging::default());

    assert!(is_delivered(&enforced, &released).await);

    let asked = |judging: &Judging| judging.asked.lock().expect("not poisoned").clone();
    assert_eq!(
        (asked(&enforced), asked(&released)),
        (vec!["sha256:1".to_owned()], vec!["sha256:1".to_owned()])
    );
}

#[tokio::test]
async fn an_artefact_still_unjudged_where_policy_is_enforced_is_tried_again() {
    let unjudged = Judging {
        unjudged: 1,
        ..Judging::default()
    };

    assert!(!is_delivered(&unjudged, &Judging::default()).await);
}

#[tokio::test]
async fn an_artefact_still_unjudged_where_it_is_released_is_tried_again() {
    let unjudged = Judging {
        unjudged: 1,
        ..Judging::default()
    };

    assert!(!is_delivered(&Judging::default(), &unjudged).await);
}

#[tokio::test]
async fn artefacts_left_to_be_judged_later_are_one_event_of_the_outbox() {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url).await;
    let pool = pool.expect("the migrated database `just up` starts");
    let artefacts = vec![format!("sha256:{}", Uuid::now_v7().simple())];

    PostgresUnjudgedArtefacts::new(pool.clone())
        .judge_later(&artefacts)
        .await
        .expect("the outbox takes it");

    let kept: Vec<String> = sqlx::query_scalar("SELECT topic FROM outbox WHERE payload = $1")
        .bind(sqlx::types::Json(ArtefactsUnjudged { artefacts }))
        .fetch_all(&pool)
        .await
        .expect("the outbox is readable");
    assert_eq!(kept, [ARTEFACTS_UNJUDGED]);
}
