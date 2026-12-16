//! Previews of draft policies kept while their pages are judged, each page asked through the
//! outbox.

use std::collections::BTreeMap;

use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy_contract::{
    JudgedUpTo, POLICY_PREVIEW_PAGE, PolicyPreviewPage, PreviewUnavailable,
};
use vauban_registry::contract::HoldingCursor;

use crate::application::port::PolicyPreviews;
use crate::application::{PreviewCount, PreviewProgress};

pub struct PostgresPolicyPreviews {
    pool: PgPool,
}

impl PostgresPolicyPreviews {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl PolicyPreviews for PostgresPolicyPreviews {
    async fn start(&self, preview: &PreviewProgress) -> Result<(), PreviewUnavailable> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "UPDATE policy_preview SET is_superseded = true
              WHERE NOT is_complete AND NOT is_superseded"
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO policy_preview (id, draft, author, started_at, progressed_at, advisory_set)
             VALUES ($1, $2, $3, $4, $5, $6)",
            preview.id,
            preview.draft,
            preview.author,
            preview.started_at,
            preview.progressed_at,
            preview.advisory_set,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        ask_for_page(&mut transaction, preview).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn find(&self, id: Uuid) -> Result<Option<PreviewProgress>, PreviewUnavailable> {
        let row = sqlx::query!(
            r#"SELECT draft, author, started_at, progressed_at, advisory_set, after_repository,
                      after_digest,
                      judged, refused,
                      refused_by_rule AS "refused_by_rule: Json<BTreeMap<String, i64>>",
                      refused_by_repository AS "refused_by_repository: Json<BTreeMap<String, i64>>",
                      served_unevaluated, pulled_recently, released, neither,
                      is_complete, is_superseded
                 FROM policy_preview WHERE id = $1"#,
            id,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(|row| {
            Ok(PreviewProgress {
                id,
                draft: row.draft,
                author: row.author,
                started_at: row.started_at,
                progressed_at: row.progressed_at,
                advisory_set: row.advisory_set,
                counted: PreviewCount {
                    judged: count(row.judged)?,
                    refused: count(row.refused)?,
                    refused_by_rule: counts(row.refused_by_rule.0)?,
                    refused_by_repository: counts(row.refused_by_repository.0)?,
                    served_unevaluated: count(row.served_unevaluated)?,
                    pulled_recently: row.pulled_recently.map(count).transpose()?,
                    released: count(row.released)?,
                    neither: count(row.neither)?,
                },
                after: row
                    .after_repository
                    .zip(row.after_digest)
                    .map(|(repository, digest)| HoldingCursor { repository, digest }),
                is_complete: row.is_complete,
                is_superseded: row.is_superseded,
            })
        })
        .transpose()
    }

    async fn forget_started_before(
        &self,
        moment: OffsetDateTime,
    ) -> Result<(), PreviewUnavailable> {
        sqlx::query!("DELETE FROM policy_preview WHERE started_at < $1", moment)
            .execute(&self.pool)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    async fn record(
        &self,
        from: Option<&HoldingCursor>,
        judged: &PreviewProgress,
    ) -> Result<(), PreviewUnavailable> {
        let counted = &judged.counted;
        let after = judged.after.as_ref();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let kept = sqlx::query!(
            "UPDATE policy_preview
                SET after_repository = $4, after_digest = $5, judged = $6, refused = $7,
                    refused_by_rule = $8, refused_by_repository = $9, served_unevaluated = $10,
                    pulled_recently = $11, released = $12, neither = $13, is_complete = $14,
                    progressed_at = $15
              WHERE id = $1 AND NOT is_complete AND NOT is_superseded
                AND after_repository IS NOT DISTINCT FROM $2
                AND after_digest IS NOT DISTINCT FROM $3",
            judged.id,
            from.map(|cursor| cursor.repository.as_str()),
            from.map(|cursor| cursor.digest.as_str()),
            after.map(|cursor| cursor.repository.as_str()),
            after.map(|cursor| cursor.digest.as_str()),
            stored(counted.judged)?,
            stored(counted.refused)?,
            Json(&counted.refused_by_rule) as _,
            Json(&counted.refused_by_repository) as _,
            stored(counted.served_unevaluated)?,
            counted.pulled_recently.map(stored).transpose()?,
            stored(counted.released)?,
            stored(counted.neither)?,
            judged.is_complete,
            judged.progressed_at,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        if kept == 1 && !judged.is_complete {
            ask_for_page(&mut transaction, judged).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }
}

/// Asks for the page of `preview` after the last holding it judged.
async fn ask_for_page(
    connection: &mut PgConnection,
    preview: &PreviewProgress,
) -> Result<(), PreviewUnavailable> {
    let page = PolicyPreviewPage {
        preview: preview.id,
        after: preview.after.as_ref().map(|cursor| JudgedUpTo {
            repository: cursor.repository.clone(),
            digest: cursor.digest.clone(),
        }),
    };
    vauban_outbox::enqueue(connection, POLICY_PREVIEW_PAGE, &page)
        .await
        .map_err(unavailable)
}

fn count(stored: i64) -> Result<u64, PreviewUnavailable> {
    u64::try_from(stored).map_err(unavailable)
}

fn counts(stored: BTreeMap<String, i64>) -> Result<BTreeMap<String, u64>, PreviewUnavailable> {
    stored
        .into_iter()
        .map(|(name, artefacts)| Ok((name, count(artefacts)?)))
        .collect()
}

fn stored(count: u64) -> Result<i64, PreviewUnavailable> {
    i64::try_from(count).map_err(unavailable)
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PreviewUnavailable {
    PreviewUnavailable(Box::new(error))
}
