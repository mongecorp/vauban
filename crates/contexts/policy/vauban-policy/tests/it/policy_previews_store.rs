//! Previews of draft policies kept in PostgreSQL while `work` judges their pages: each page asked
//! through the outbox, kept once, and none after the preview is complete or superseded.

use std::collections::BTreeMap;

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_policy::application::port::PolicyPreviews;
use vauban_policy::application::{PreviewCount, PreviewProgress};
use vauban_policy::infrastructure::postgres::PostgresPolicyPreviews;
use vauban_policy_contract::POLICY_PREVIEW_PAGE;
use vauban_registry::contract::HoldingCursor;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// Starting a preview supersedes every other: one test at a time starts one.
static ONE_PREVIEW_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn started() -> PreviewProgress {
    let started_at = OffsetDateTime::now_utc()
        .replace_millisecond(0)
        .expect("a whole second");
    PreviewProgress {
        id: Uuid::now_v7(),
        draft: "[[rules]]\nid = \"worst-findings\"\n".to_owned(),
        author: Uuid::now_v7().to_string(),
        started_at,
        progressed_at: started_at,
        advisory_set: 12,
        counted: PreviewCount::default(),
        after: None,
        is_complete: false,
        is_superseded: false,
    }
}

fn cursor(digest: &str) -> HoldingCursor {
    HoldingCursor {
        repository: "remote/hub/library/app".to_owned(),
        digest: format!("sha256:{digest:0>64}"),
    }
}

/// `preview` with a page judged up to `digest`.
fn judged(preview: &PreviewProgress, digest: &str, is_complete: bool) -> PreviewProgress {
    PreviewProgress {
        progressed_at: preview.started_at + time::Duration::seconds(30),
        counted: PreviewCount {
            judged: 500,
            refused: 3,
            refused_by_rule: BTreeMap::from([("worst-findings".to_owned(), 3)]),
            refused_by_repository: BTreeMap::from([("remote/hub".to_owned(), 3)]),
            served_unevaluated: 1,
            pulled_recently: None,
            released: 2,
            neither: 1,
        },
        after: Some(cursor(digest)),
        is_complete,
        ..preview.clone()
    }
}

async fn found(previews: &PostgresPolicyPreviews, id: Uuid) -> PreviewProgress {
    previews
        .find(id)
        .await
        .expect("the previews are readable")
        .expect("the preview is kept")
}

/// The pages asked for `preview`, as the digest each starts after; none for the first.
async fn pages_asked(pool: &PgPool, preview: Uuid) -> Vec<Option<String>> {
    sqlx::query_scalar(
        "SELECT payload->'after'->>'digest' FROM outbox
          WHERE topic = $1 AND payload->>'preview' = $2
          ORDER BY enqueued_at, id",
    )
    .bind(POLICY_PREVIEW_PAGE)
    .bind(preview.to_string())
    .fetch_all(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn a_started_preview_is_kept_as_it_started() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let previews = PostgresPolicyPreviews::new(pool().await);
    let preview = started();

    previews.start(&preview).await.expect("the preview starts");

    assert_eq!(found(&previews, preview.id).await, preview);
}

#[tokio::test]
async fn a_started_preview_asks_for_its_first_page() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let pool = pool().await;
    let preview = started();

    PostgresPolicyPreviews::new(pool.clone())
        .start(&preview)
        .await
        .expect("the preview starts");

    assert_eq!(pages_asked(&pool, preview.id).await, vec![None]);
}

#[tokio::test]
async fn a_started_preview_supersedes_the_one_still_judged() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let previews = PostgresPolicyPreviews::new(pool().await);
    let earlier = started();
    previews.start(&earlier).await.expect("the preview starts");

    previews
        .start(&started())
        .await
        .expect("the preview starts");

    assert!(found(&previews, earlier.id).await.is_superseded);
}

#[tokio::test]
async fn a_complete_preview_is_not_superseded() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let previews = PostgresPolicyPreviews::new(pool().await);
    let earlier = started();
    previews.start(&earlier).await.expect("the preview starts");
    previews
        .record(None, &judged(&earlier, "a", true))
        .await
        .expect("the page is kept");

    previews
        .start(&started())
        .await
        .expect("the preview starts");

    assert!(!found(&previews, earlier.id).await.is_superseded);
}

#[tokio::test]
async fn a_judged_page_is_kept_and_the_next_page_asked() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let pool = pool().await;
    let previews = PostgresPolicyPreviews::new(pool.clone());
    let preview = started();
    previews.start(&preview).await.expect("the preview starts");
    let page = judged(&preview, "a", false);

    previews
        .record(None, &page)
        .await
        .expect("the page is kept");

    assert_eq!(
        (
            found(&previews, preview.id).await,
            pages_asked(&pool, preview.id).await
        ),
        (page, vec![None, Some(cursor("a").digest)])
    );
}

#[tokio::test]
async fn the_page_that_completes_a_preview_asks_for_no_other() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let pool = pool().await;
    let previews = PostgresPolicyPreviews::new(pool.clone());
    let preview = started();
    previews.start(&preview).await.expect("the preview starts");

    previews
        .record(None, &judged(&preview, "a", true))
        .await
        .expect("the page is kept");

    assert_eq!(pages_asked(&pool, preview.id).await, vec![None]);
}

#[tokio::test]
async fn a_page_judged_from_where_the_preview_no_longer_stands_is_not_kept() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let pool = pool().await;
    let previews = PostgresPolicyPreviews::new(pool.clone());
    let preview = started();
    previews.start(&preview).await.expect("the preview starts");
    let first = judged(&preview, "a", false);
    previews
        .record(None, &first)
        .await
        .expect("the page is kept");

    previews
        .record(None, &judged(&preview, "b", false))
        .await
        .expect("the page is turned away");

    assert_eq!(
        (
            found(&previews, preview.id).await,
            pages_asked(&pool, preview.id).await.len()
        ),
        (first, 2)
    );
}

#[tokio::test]
async fn a_superseded_preview_keeps_no_page() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let previews = PostgresPolicyPreviews::new(pool().await);
    let earlier = started();
    previews.start(&earlier).await.expect("the preview starts");
    previews
        .start(&started())
        .await
        .expect("the preview starts");

    previews
        .record(None, &judged(&earlier, "a", false))
        .await
        .expect("the page is turned away");

    assert_eq!(found(&previews, earlier.id).await.counted.judged, 0);
}

#[tokio::test]
async fn a_preview_never_started_is_not_found() {
    let previews = PostgresPolicyPreviews::new(pool().await);

    let found = previews
        .find(Uuid::now_v7())
        .await
        .expect("the previews are readable");

    assert_eq!(found, None);
}

#[tokio::test]
async fn previews_started_before_a_moment_are_forgotten_and_later_ones_kept() {
    let _turn = ONE_PREVIEW_AT_A_TIME.lock().await;
    let previews = PostgresPolicyPreviews::new(pool().await);
    let old = PreviewProgress {
        started_at: OffsetDateTime::now_utc() - Duration::days(400_000),
        ..started()
    };
    let recent = started();
    previews.start(&old).await.expect("the preview starts");
    previews.start(&recent).await.expect("the preview starts");

    previews
        .forget_started_before(recent.started_at - Duration::days(1))
        .await
        .expect("the old previews are forgotten");

    assert_eq!(
        (
            previews.find(old.id).await.expect("readable").is_some(),
            previews.find(recent.id).await.expect("readable").is_some()
        ),
        (false, true)
    );
}
