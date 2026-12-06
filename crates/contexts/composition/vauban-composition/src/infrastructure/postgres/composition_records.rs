//! Compositions in PostgreSQL: components interned by purl, their occurrences per artefact, the
//! quality, `artefact_facts_version` and the outcome's event, in one transaction.

use sqlx::{PgConnection, PgPool};
use vauban_storage::contract::Digest;

use crate::application::port::{CompositionRecords, RecordsError};
use crate::contract::{
    ArtefactCompositions, COMPONENTS_EXTRACTED, COMPOSITION_RECORDED, COMPOSITION_UNDETERMINED,
    Component, ComponentsExtracted, CompositionQuality, CompositionRecorded,
    CompositionUndetermined, Licence, Occurrence, ReadModelError,
};
use crate::domain::{self, Composition};

pub struct PostgresCompositionRecords {
    pool: PgPool,
}

impl PostgresCompositionRecords {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RecordsError {
    RecordsError(Box::new(error))
}

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> ReadModelError {
    ReadModelError(Box::new(error))
}

impl CompositionRecords for PostgresCompositionRecords {
    async fn is_recorded(&self, digest: &Digest) -> Result<bool, RecordsError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM artefact_composition WHERE artefact_digest = $1) AS "is_recorded!""#,
            digest.to_string(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn record(
        &self,
        repository: &str,
        digest: &Digest,
        composition: &Composition,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let digest = digest.to_string();
        if !claim(&mut transaction, &digest, &composition.quality).await? {
            return Ok(());
        }
        for occurrence in &composition.occurrences {
            record_occurrence(&mut transaction, &digest, occurrence).await?;
        }
        let facts_version = bump_facts_version(&mut transaction, &digest).await?;
        publish(
            &mut transaction,
            repository,
            &digest,
            facts_version,
            &composition.quality,
        )
        .await?;
        transaction.commit().await.map_err(unavailable)
    }
}

/// Inserts the quality row; `false` when another delivery recorded this digest first.
async fn claim(
    transaction: &mut PgConnection,
    digest: &str,
    quality: &CompositionQuality,
) -> Result<bool, RecordsError> {
    let (label, reasons) = stored_quality(quality).map_err(unavailable)?;
    let inserted = sqlx::query!(
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons) VALUES ($1, $2, $3)
         ON CONFLICT (artefact_digest) DO NOTHING",
        digest,
        label,
        reasons,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(inserted.rows_affected() == 1)
}

async fn record_occurrence(
    transaction: &mut PgConnection,
    digest: &str,
    occurrence: &domain::Occurrence,
) -> Result<(), RecordsError> {
    let component = &occurrence.component;
    let licence = serde_json::to_value(&component.licence).map_err(unavailable)?;
    let component_id = sqlx::query_scalar!(
        "INSERT INTO component (purl, purl_type, namespace, name, version, licence, source)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (purl) DO UPDATE SET licence = CASE
             WHEN component.licence->>'state' = 'undetermined' THEN EXCLUDED.licence
             ELSE component.licence
         END, source = coalesce(component.source, EXCLUDED.source)
         RETURNING id",
        component.purl(),
        component.package_type.as_str(),
        component.namespace,
        component.name,
        component.version,
        licence,
        component.source,
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
        digest,
        component_id,
        occurrence.path,
        occurrence.layer.to_string(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

async fn bump_facts_version(
    transaction: &mut PgConnection,
    digest: &str,
) -> Result<i64, RecordsError> {
    sqlx::query_scalar!(
        "INSERT INTO artefact_facts (digest, facts_version) VALUES ($1, 1)
         ON CONFLICT (digest) DO UPDATE SET facts_version = artefact_facts.facts_version + 1
         RETURNING facts_version",
        digest,
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(unavailable)
}

/// Recorded, always. Complete or partial: its components are extracted. Partial or unknown: it is
/// undetermined.
async fn publish(
    transaction: &mut PgConnection,
    repository: &str,
    digest: &str,
    facts_version: i64,
    quality: &CompositionQuality,
) -> Result<(), RecordsError> {
    if !matches!(quality, CompositionQuality::Unknown { .. }) {
        let extracted = ComponentsExtracted {
            repository: repository.to_owned(),
            digest: digest.to_owned(),
            facts_version,
        };
        vauban_outbox::enqueue(transaction, COMPONENTS_EXTRACTED, &extracted)
            .await
            .map_err(unavailable)?;
    }
    let recorded = CompositionRecorded {
        repository: repository.to_owned(),
        digest: digest.to_owned(),
        facts_version,
    };
    vauban_outbox::enqueue(&mut *transaction, COMPOSITION_RECORDED, &recorded)
        .await
        .map_err(unavailable)?;
    if quality != &CompositionQuality::Complete {
        let undetermined = CompositionUndetermined {
            repository: repository.to_owned(),
            digest: digest.to_owned(),
            facts_version,
            quality: quality.clone(),
        };
        vauban_outbox::enqueue(transaction, COMPOSITION_UNDETERMINED, &undetermined)
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

fn stored_quality(
    quality: &CompositionQuality,
) -> Result<(&'static str, serde_json::Value), serde_json::Error> {
    match quality {
        CompositionQuality::Complete => Ok(("complete", serde_json::json!([]))),
        CompositionQuality::Partial { reasons } => Ok(("partial", serde_json::to_value(reasons)?)),
        CompositionQuality::Unknown { reason } => Ok(("unknown", serde_json::to_value(reason)?)),
    }
}

fn read_quality(
    label: &str,
    reasons: serde_json::Value,
) -> Result<CompositionQuality, serde_json::Error> {
    match label {
        "complete" => Ok(CompositionQuality::Complete),
        "partial" => Ok(CompositionQuality::Partial {
            reasons: serde_json::from_value(reasons)?,
        }),
        _ => Ok(CompositionQuality::Unknown {
            reason: serde_json::from_value(reasons)?,
        }),
    }
}

impl ArtefactCompositions for PostgresCompositionRecords {
    async fn quality(&self, digest: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        let row = sqlx::query!(
            "SELECT quality, reasons FROM artefact_composition WHERE artefact_digest = $1",
            digest,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        row.map(|row| read_quality(&row.quality, row.reasons))
            .transpose()
            .map_err(unreadable)
    }

    async fn occurrences(&self, digest: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT c.purl, c.purl_type, c.namespace, c.name, c.version, c.licence, c.source,
                    ac.path, ac.layer_digest
             FROM artefact_component ac JOIN component c ON c.id = ac.component_id
             WHERE ac.artefact_digest = $1
             ORDER BY c.purl, ac.path",
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                let licence: Licence = serde_json::from_value(row.licence)?;
                Ok(Occurrence {
                    component: Component {
                        purl: row.purl,
                        purl_type: row.purl_type,
                        namespace: row.namespace,
                        name: row.name,
                        version: row.version,
                        licence,
                        source: row.source,
                    },
                    path: row.path,
                    layer: row.layer_digest,
                })
            })
            .collect::<Result<_, serde_json::Error>>()
            .map_err(unreadable)
    }

    async fn facts_version(&self, digest: &str) -> Result<i64, ReadModelError> {
        let facts_version = sqlx::query_scalar!(
            "SELECT facts_version FROM artefact_facts WHERE digest = $1",
            digest,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(facts_version.unwrap_or(0))
    }
}
