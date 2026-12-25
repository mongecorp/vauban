//! Compositions in PostgreSQL: components interned by purl, their occurrences per artefact, the
//! quality, `artefact_facts_version` and the outcome's event, in one transaction.

use std::collections::HashMap;

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use vauban_outbox::Settlement;
use vauban_provenance::contract::PROVENANCE_CHANGED;
use vauban_registry::contract::{ARTEFACT_INGESTED, OCI_INDEX_TYPES};
use vauban_storage::contract::Digest;

use crate::application::port::{
    CompositionRecords, GivenUpCompositions, LearntComposability, Recognised, RecognisedSboms,
    RecordsError, SupplySettling,
};
use crate::contract::{
    ArtefactCompositions, ArtefactOccurrence, COMPONENTS_EXTRACTED, COMPOSITION_RECORDED,
    COMPOSITION_UNDETERMINED, CompleteCompositions, Component, ComponentsExtracted,
    ComponentsNamed, CompositionActivity, CompositionProgress, CompositionQuality,
    CompositionRecorded, CompositionSource, CompositionUndetermined, CompositionsEnded,
    FactsVersions, IncompleteComposition, Licence, NamedComponent, Occurrence, PackageKind,
    PackageKinds, PackageName, PackageOccurrences, ReadModelError, RecordedCompositions,
    SuppliedSbom, SuppliedSboms, SupplyReading, UndeterminedCompositions, UnknownReason,
};
use crate::domain::{self, Composition, SuppliedClaims};
use crate::infrastructure::artefact_ingested::COMPOSITION;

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

impl GivenUpCompositions for PostgresCompositionRecords {
    /// With nothing left to compose it, an artefact still not recorded is given up too: the record
    /// is read after the outbox, so one composed meanwhile is not mistaken for it.
    async fn is_given_up(&self, digest: &Digest) -> Result<bool, ReadModelError> {
        let settlement = vauban_outbox::settlement(
            &self.pool,
            ARTEFACT_INGESTED,
            COMPOSITION,
            &digest.to_string(),
        )
        .await
        .map_err(unreadable)?;
        match settlement {
            Settlement::Awaited => Ok(false),
            Settlement::GivenUp => Ok(true),
            Settlement::Settled => Ok(!self.is_recorded(digest).await.map_err(unreadable)?),
        }
    }
}

impl LearntComposability for PostgresCompositionRecords {
    async fn is_composable(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<bool>, ReadModelError> {
        sqlx::query_scalar!(
            "SELECT is_composable FROM artefact_composability
              WHERE artefact_digest = $1 AND media_type = $2",
            digest.to_string(),
            media_type,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)
    }

    async fn learn(
        &self,
        digest: &Digest,
        media_type: &str,
        is_composable: bool,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        learn_in(
            &mut transaction,
            &digest.to_string(),
            media_type,
            is_composable,
        )
        .await?;
        transaction.commit().await.map_err(unavailable)
    }
}

impl RecognisedSboms for PostgresCompositionRecords {
    async fn recognised(&self, manifest: &Digest) -> Result<Option<Recognised>, ReadModelError> {
        let row = sqlx::query_scalar!(
            "SELECT subject_digest FROM supplied_sbom_recognition WHERE artefact_digest = $1",
            manifest.to_string(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        let Some(subject) = row else {
            return Ok(None);
        };
        Ok(Some(match subject {
            Some(subject) => Recognised::SbomOf(subject.parse().map_err(unreadable)?),
            None => Recognised::NotAnSbom,
        }))
    }

    async fn recognise(
        &self,
        manifest: &Digest,
        recognised: &Recognised,
    ) -> Result<(), RecordsError> {
        let subject = match recognised {
            Recognised::SbomOf(subject) => Some(subject.to_string()),
            Recognised::NotAnSbom => None,
        };
        sqlx::query!(
            "INSERT INTO supplied_sbom_recognition (artefact_digest, subject_digest) VALUES ($1, $2)
             ON CONFLICT (artefact_digest) DO NOTHING",
            manifest.to_string(),
            subject,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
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
        media_type: &str,
        digest: &Digest,
        composition: &Composition,
        held_as: Option<&domain::Occurrence>,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let digest = digest.to_string();
        lock_subject(&mut transaction, &digest).await?;
        if !claim(&mut transaction, &digest, &composition.quality).await? {
            if let Some(held_as) = held_as {
                add_if_absent(&mut transaction, repository, media_type, &digest, held_as).await?;
            }
            return transaction.commit().await.map_err(unavailable);
        }
        for occurrence in &composition.occurrences {
            record_occurrence(&mut transaction, &digest, occurrence).await?;
        }
        reconcile_supplied(&mut transaction, &digest).await?;
        let facts_version = bump_facts_version(&mut transaction, &digest).await?;
        publish(
            &mut transaction,
            repository,
            media_type,
            &digest,
            facts_version,
            &composition.quality,
            !composition.occurrences.is_empty(),
        )
        .await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn add_held_as(
        &self,
        repository: &str,
        media_type: &str,
        digest: &Digest,
        held_as: &domain::Occurrence,
    ) -> Result<bool, RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let digest = digest.to_string();
        lock_subject(&mut transaction, &digest).await?;
        let is_recorded =
            add_if_absent(&mut transaction, repository, media_type, &digest, held_as).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(is_recorded)
    }

    async fn record_never_composed(
        &self,
        repository: &str,
        media_type: &str,
        digest: &Digest,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let digest = digest.to_string();
        learn_in(&mut transaction, &digest, media_type, false).await?;
        if awaits_judging_on_supply(&mut transaction, &digest).await?
            && let Some(unknown) = unknown_of(&mut transaction, &digest, None).await?
        {
            undetermined_again(&mut transaction, Some(repository), &digest, unknown).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn record_supplied(
        &self,
        repository: &str,
        subject: &Digest,
        sbom: &Digest,
        supplier: &str,
        claims: &SuppliedClaims,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        lock_subject(&mut transaction, &subject).await?;
        let claimed: Vec<&str> = claims.purls().collect();
        let claimed = serde_json::to_value(claimed).map_err(unavailable)?;
        let supplied = sqlx::query!(
            "INSERT INTO supplied_sbom (artefact_digest, sbom_digest, supplier, claimed)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (artefact_digest, sbom_digest) DO UPDATE SET deleted_at = NULL
              WHERE supplied_sbom.deleted_at IS NOT NULL",
            subject,
            sbom.to_string(),
            supplier,
            claimed,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let recorded = sqlx::query!(
            "SELECT quality, reasons FROM artefact_composition WHERE artefact_digest = $1",
            subject,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if recorded.is_some() {
            reconcile_supplied(&mut transaction, &subject).await?;
        }
        if supplied.rows_affected() == 1 {
            let recorded = recorded.map(|recorded| (recorded.quality, recorded.reasons));
            if let Some(unknown) = unknown_of(&mut transaction, &subject, recorded).await? {
                undetermined_again(&mut transaction, Some(repository), &subject, unknown).await?;
            }
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn supplied_by(&self, sbom: &Digest) -> Result<Vec<Digest>, RecordsError> {
        let subjects = sqlx::query_scalar!(
            "SELECT artefact_digest FROM supplied_sbom
              WHERE sbom_digest = $1 AND deleted_at IS NULL
              ORDER BY artefact_digest",
            sbom.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        subjects
            .into_iter()
            .map(|subject| subject.parse().map_err(unavailable))
            .collect()
    }

    async fn announce_signed(
        &self,
        sbom: &Digest,
        revision: i64,
        held: &[(Digest, String)],
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let signed = sqlx::query!(
            r#"UPDATE supplied_sbom
                  SET announced_revision = greatest(coalesce(announced_revision, 0), $2::bigint)
                WHERE sbom_digest = $1 AND deleted_at IS NULL
                  AND ($2::bigint = 0 OR coalesce(announced_revision, 0) < $2::bigint)
            RETURNING artefact_digest,
                      (SELECT quality FROM artefact_composition c
                        WHERE c.artefact_digest = supplied_sbom.artefact_digest) AS quality,
                      (SELECT reasons FROM artefact_composition c
                        WHERE c.artefact_digest = supplied_sbom.artefact_digest) AS reasons"#,
            sbom.to_string(),
            revision,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let mut subjects: Vec<_> = signed
            .into_iter()
            .map(|row| (row.artefact_digest, row.quality, row.reasons))
            .collect();
        subjects.sort_by(|(one, ..), (other, ..)| one.cmp(other));
        announce_unknown_held(&mut transaction, subjects.into_iter(), held).await?;
        transaction.commit().await.map_err(unavailable)
    }

    type Settling = PostgresSupplySettling;

    async fn settling(&self, sbom: &Digest) -> Result<PostgresSupplySettling, RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let sbom = sbom.to_string();
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            sbom
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let subjects = sqlx::query_scalar!(
            "SELECT artefact_digest FROM supplied_sbom WHERE sbom_digest = $1 ORDER BY artefact_digest",
            sbom,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|subject| subject.parse().map_err(unavailable))
        .collect::<Result<_, _>>()?;
        Ok(PostgresSupplySettling {
            transaction,
            sbom,
            subjects,
        })
    }
}

/// One SBOM's supplied rows, under its lock until settled.
pub struct PostgresSupplySettling {
    transaction: Transaction<'static, Postgres>,
    sbom: String,
    subjects: Vec<Digest>,
}

impl SupplySettling for PostgresSupplySettling {
    fn subjects(&self) -> &[Digest] {
        &self.subjects
    }

    async fn settle(
        mut self,
        is_held: bool,
        held: &[(Digest, String)],
    ) -> Result<(), RecordsError> {
        for subject in &self.subjects {
            lock_subject(&mut self.transaction, &subject.to_string()).await?;
        }
        let changed = sqlx::query!(
            r#"UPDATE supplied_sbom
                  SET deleted_at = CASE WHEN $2 THEN NULL ELSE now() END
                WHERE sbom_digest = $1 AND (deleted_at IS NULL) = NOT $2
            RETURNING artefact_digest,
                      (SELECT quality FROM artefact_composition c
                        WHERE c.artefact_digest = supplied_sbom.artefact_digest) AS quality,
                      (SELECT reasons FROM artefact_composition c
                        WHERE c.artefact_digest = supplied_sbom.artefact_digest) AS reasons"#,
            self.sbom,
            is_held,
        )
        .fetch_all(&mut *self.transaction)
        .await
        .map_err(unavailable)?;
        let subjects = changed
            .into_iter()
            .map(|row| (row.artefact_digest, row.quality, row.reasons));
        announce_unknown_held(&mut self.transaction, subjects, held).await?;
        self.transaction.commit().await.map_err(unavailable)
    }
}

/// Keeps whether anything composes `digest` held as `media_type`, unless already learnt.
async fn learn_in(
    transaction: &mut PgConnection,
    digest: &str,
    media_type: &str,
    is_composable: bool,
) -> Result<(), RecordsError> {
    if !is_composable {
        lock_subject(transaction, digest).await?;
    }
    sqlx::query!(
        "INSERT INTO artefact_composability (artefact_digest, media_type, is_composable)
         VALUES ($1, $2, $3) ON CONFLICT (artefact_digest, media_type) DO NOTHING",
        digest,
        media_type,
        is_composable,
    )
    .execute(transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Whether an SBOM is supplied for `digest`, never announced yet: an artefact has facts from its
/// first announcement on.
async fn awaits_judging_on_supply(
    transaction: &mut PgConnection,
    digest: &str,
) -> Result<bool, RecordsError> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM supplied_sbom
                           WHERE artefact_digest = $1 AND deleted_at IS NULL)
                  AND NOT EXISTS (SELECT 1 FROM artefact_facts WHERE digest = $1)
                      AS "awaits_judging!""#,
        digest,
    )
    .fetch_one(transaction)
    .await
    .map_err(unavailable)
}

/// Moves the facts of `digest`, recorded `quality`, and announces it undetermined in `repository`
/// where one holds it, so it is judged again.
async fn undetermined_again(
    transaction: &mut PgConnection,
    repository: Option<&str>,
    digest: &str,
    quality: CompositionQuality,
) -> Result<(), RecordsError> {
    let facts_version = bump_facts_version(transaction, digest).await?;
    let Some(repository) = repository else {
        return Ok(());
    };
    let undetermined = CompositionUndetermined {
        repository: repository.to_owned(),
        digest: digest.to_owned(),
        facts_version,
        quality,
    };
    vauban_outbox::enqueue(transaction, COMPOSITION_UNDETERMINED, &undetermined)
        .await
        .map_err(unavailable)
}

/// Moves the facts of each subject whose components are unknown, and announces it undetermined again
/// in the repository `held` names for it, where one does.
async fn announce_unknown_held(
    transaction: &mut PgConnection,
    subjects: impl Iterator<Item = (String, Option<String>, Option<serde_json::Value>)>,
    held: &[(Digest, String)],
) -> Result<(), RecordsError> {
    for (subject, quality, reasons) in subjects {
        let Some(unknown) = unknown_of(transaction, &subject, quality.zip(reasons)).await? else {
            continue;
        };
        let repository = held
            .iter()
            .find(|(held, _)| held.to_string() == subject)
            .map(|(_, repository)| repository.as_str());
        undetermined_again(transaction, repository, &subject, unknown).await?;
    }
    Ok(())
}

/// The unknown quality `digest` was `recorded` with, or has where nothing composes it; none where
/// its composition is known, or still awaited, and for an image index, judged by its images.
async fn unknown_of(
    transaction: &mut PgConnection,
    digest: &str,
    recorded: Option<(String, serde_json::Value)>,
) -> Result<Option<CompositionQuality>, RecordsError> {
    if let Some((quality, reasons)) = recorded {
        let quality = read_quality(&quality, reasons).map_err(unavailable)?;
        return Ok(matches!(quality, CompositionQuality::Unknown { .. }).then_some(quality));
    }
    let is_never_composed = sqlx::query_scalar!(
        r#"SELECT coalesce(bool_and(NOT is_composable AND media_type <> ALL($2)), false)
                      AS "is_never_composed!"
             FROM artefact_composability WHERE artefact_digest = $1"#,
        digest,
        &OCI_INDEX_TYPES.map(str::to_owned),
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(is_never_composed.then_some(CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    }))
}

/// Serialises the recording of an artefact's composition, or that nothing composes it, and of the
/// SBOMs supplied for it, so the second to commit always sees the first.
async fn lock_subject(transaction: &mut PgConnection, digest: &str) -> Result<(), RecordsError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        digest
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Reconciles every SBOM supplied for `digest` not yet reconciled against its composition.
async fn reconcile_supplied(
    transaction: &mut PgConnection,
    digest: &str,
) -> Result<(), RecordsError> {
    let extracted = sqlx::query_scalar!(
        "SELECT DISTINCT c.purl FROM artefact_component ac JOIN component c ON c.id = ac.component_id
         WHERE ac.artefact_digest = $1",
        digest,
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let pending = sqlx::query!(
        "SELECT sbom_digest, claimed FROM supplied_sbom
         WHERE artefact_digest = $1 AND divergence IS NULL",
        digest,
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(unavailable)?;
    for supplied in pending {
        let claimed: Vec<String> = serde_json::from_value(supplied.claimed).map_err(unavailable)?;
        let divergence = domain::reconcile(&SuppliedClaims::of(claimed), &extracted);
        sqlx::query!(
            "UPDATE supplied_sbom SET divergence = $3 WHERE artefact_digest = $1 AND sbom_digest = $2",
            digest,
            supplied.sbom_digest,
            serde_json::to_value(divergence).map_err(unavailable)?,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
    }
    Ok(())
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

/// Adds `held_as` to the composition recorded for `digest` unless it holds that package, bumping
/// its facts and asking for it to be matched; false when nothing is recorded for `digest`.
async fn add_if_absent(
    transaction: &mut PgConnection,
    repository: &str,
    media_type: &str,
    digest: &str,
    held_as: &domain::Occurrence,
) -> Result<bool, RecordsError> {
    let recorded = sqlx::query!(
        r#"SELECT composition.quality, composition.reasons,
                  EXISTS (SELECT 1 FROM artefact_component held
                          JOIN component ON component.id = held.component_id
                          WHERE held.artefact_digest = composition.artefact_digest
                            AND component.purl = $2) AS "is_named!"
           FROM artefact_composition composition
           WHERE composition.artefact_digest = $1"#,
        digest,
        held_as.component.purl(),
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let Some(recorded) = recorded else {
        return Ok(false);
    };
    if recorded.is_named {
        return Ok(true);
    }
    let quality = read_quality(&recorded.quality, recorded.reasons).map_err(unavailable)?;
    record_occurrence(transaction, digest, held_as).await?;
    let facts_version = bump_facts_version(transaction, digest).await?;
    publish(
        transaction,
        repository,
        media_type,
        digest,
        facts_version,
        &quality,
        true,
    )
    .await?;
    Ok(true)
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

/// Recorded, always. Complete, partial or holding components: its components are extracted.
/// Partial or unknown: it is undetermined.
async fn publish(
    transaction: &mut PgConnection,
    repository: &str,
    media_type: &str,
    digest: &str,
    facts_version: i64,
    quality: &CompositionQuality,
    has_components: bool,
) -> Result<(), RecordsError> {
    if has_components || !matches!(quality, CompositionQuality::Unknown { .. }) {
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
        media_type: media_type.to_owned(),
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

impl PackageOccurrences for PostgresCompositionRecords {
    async fn named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<ArtefactOccurrence>, ReadModelError> {
        let purl_types: Vec<&str> = packages.iter().map(|p| p.purl_type.as_str()).collect();
        let namespaces: Vec<Option<&str>> =
            packages.iter().map(|p| p.namespace.as_deref()).collect();
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        let rows = sqlx::query!(
            "SELECT DISTINCT ac.artefact_digest, c.purl, c.purl_type, c.namespace, c.name,
                    c.version, c.licence, c.source, ac.path, ac.layer_digest
             FROM unnest($1::text[], $2::text[], $3::text[]) AS named (purl_type, namespace, name)
             JOIN component c
               ON c.purl_type = named.purl_type
              AND (named.namespace IS NULL OR c.namespace = named.namespace)
              AND (c.name = named.name OR c.source = named.name)
             JOIN artefact_component ac ON ac.component_id = c.id
             ORDER BY ac.artefact_digest, c.purl, ac.path",
            &purl_types as &[&str],
            &namespaces as &[Option<&str>],
            &names as &[&str],
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                let licence: Licence = serde_json::from_value(row.licence)?;
                Ok(ArtefactOccurrence {
                    artefact_digest: row.artefact_digest,
                    occurrence: Occurrence {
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
                    },
                })
            })
            .collect::<Result<_, serde_json::Error>>()
            .map_err(unreadable)
    }
}

impl ComponentsNamed for PostgresCompositionRecords {
    async fn components_named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        let purl_types: Vec<&str> = packages.iter().map(|p| p.purl_type.as_str()).collect();
        let namespaces: Vec<Option<&str>> =
            packages.iter().map(|p| p.namespace.as_deref()).collect();
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        let rows = sqlx::query!(
            "WITH named AS (
               SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
                 AS named (purl_type, namespace, name)
             ), matching AS (
               SELECT c.id FROM named JOIN component c
                 ON c.purl_type = named.purl_type AND c.name = named.name
                AND (named.namespace IS NULL OR c.namespace = named.namespace)
               UNION
               SELECT c.id FROM named JOIN component c
                 ON c.purl_type = named.purl_type AND c.source = named.name
                AND (named.namespace IS NULL OR c.namespace = named.namespace)
             )
             SELECT c.id, c.purl, c.purl_type, c.namespace, c.name, c.version,
                    c.licence, c.source
             FROM matching JOIN component c ON c.id = matching.id
             WHERE EXISTS (SELECT 1 FROM artefact_component ac WHERE ac.component_id = c.id)
             ORDER BY c.id",
            &purl_types as &[&str],
            &namespaces as &[Option<&str>],
            &names as &[&str],
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                let licence: Licence = serde_json::from_value(row.licence)?;
                Ok(NamedComponent {
                    handle: row.id,
                    component: Component {
                        purl: row.purl,
                        purl_type: row.purl_type,
                        namespace: row.namespace,
                        name: row.name,
                        version: row.version,
                        licence,
                        source: row.source,
                    },
                })
            })
            .collect::<Result<_, serde_json::Error>>()
            .map_err(unreadable)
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

    async fn quality_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, CompositionQuality>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT artefact_digest, quality, reasons FROM artefact_composition
             WHERE artefact_digest = ANY($1)",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.artefact_digest,
                    read_quality(&row.quality, row.reasons)?,
                ))
            })
            .collect::<Result<_, serde_json::Error>>()
            .map_err(unreadable)
    }

    async fn occurrences_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<Occurrence>>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT ac.artefact_digest, c.purl, c.purl_type, c.namespace, c.name, c.version,
                    c.licence, c.source, ac.path, ac.layer_digest
             FROM artefact_component ac JOIN component c ON c.id = ac.component_id
             WHERE ac.artefact_digest = ANY($1)
             ORDER BY ac.artefact_digest, c.purl, ac.path",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        let mut occurrences: HashMap<String, Vec<Occurrence>> = HashMap::new();
        for row in rows {
            let licence: Licence = serde_json::from_value(row.licence).map_err(unreadable)?;
            occurrences
                .entry(row.artefact_digest)
                .or_default()
                .push(Occurrence {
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
                });
        }
        Ok(occurrences)
    }
}

impl PackageKinds for PostgresCompositionRecords {
    async fn kinds_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PackageKind>>, ReadModelError> {
        let rows = sqlx::query!(
            r#"SELECT ac.artefact_digest, c.purl_type,
                      nullif(split_part(split_part(
                        replace(split_part(c.purl, '#', 1), '?', '&'),
                        '&distro=', 2), '&', 1), '') AS distro,
                      count(*) AS "components!"
               FROM artefact_component ac JOIN component c ON c.id = ac.component_id
               WHERE ac.artefact_digest = ANY($1)
               GROUP BY 1, 2, 3
               ORDER BY 1, 2, 3"#,
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        let mut kinds: HashMap<String, Vec<PackageKind>> = HashMap::new();
        for row in rows {
            kinds
                .entry(row.artefact_digest)
                .or_default()
                .push(PackageKind {
                    purl_type: row.purl_type,
                    distro: row.distro,
                    components: row.components.unsigned_abs(),
                });
        }
        Ok(kinds)
    }
}

impl CompositionsEnded for PostgresCompositionRecords {
    /// Ended once composing it is no longer owed, as `is_given_up` reads it.
    async fn have_ended(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        let unsettled =
            vauban_outbox::unsettled_among(&self.pool, ARTEFACT_INGESTED, COMPOSITION, digests)
                .await
                .map_err(unreadable)?;
        Ok(digests
            .iter()
            .map(|digest| unsettled.get(digest) != Some(&Settlement::Awaited))
            .collect())
    }
}

impl FactsVersions for PostgresCompositionRecords {
    async fn facts_versions(&self, digests: &[String]) -> Result<Vec<i64>, ReadModelError> {
        let recorded: std::collections::HashMap<String, i64> = sqlx::query!(
            "SELECT digest, facts_version FROM artefact_facts WHERE digest = ANY($1)",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?
        .into_iter()
        .map(|row| (row.digest, row.facts_version))
        .collect();
        Ok(digests
            .iter()
            .map(|digest| recorded.get(digest).copied().unwrap_or(0))
            .collect())
    }
}

impl SupplyReading for PostgresCompositionRecords {
    async fn is_any_unread(&self, manifests: &[Digest]) -> Result<bool, ReadModelError> {
        if manifests.is_empty() {
            return Ok(false);
        }
        let manifests: Vec<String> = manifests.iter().map(Digest::to_string).collect();
        let ingested =
            vauban_outbox::unsettled_among(&self.pool, ARTEFACT_INGESTED, COMPOSITION, &manifests)
                .await
                .map_err(unreadable)?;
        let revised =
            vauban_outbox::unsettled_about(&self.pool, PROVENANCE_CHANGED, COMPOSITION, &manifests)
                .await
                .map_err(unreadable)?;
        Ok(ingested
            .values()
            .chain(revised.values())
            .any(|settlement| *settlement == Settlement::Awaited))
    }
}

impl SuppliedSboms for PostgresCompositionRecords {
    async fn supplied(&self, digest: &str) -> Result<Vec<SuppliedSbom>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT sbom_digest, supplier, claimed, divergence FROM supplied_sbom
             WHERE artefact_digest = $1 AND deleted_at IS NULL ORDER BY recorded_at, sbom_digest",
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                Ok(SuppliedSbom {
                    sbom_digest: row.sbom_digest,
                    supplier: row.supplier,
                    claimed: serde_json::from_value(row.claimed)?,
                    divergence: row.divergence.map(serde_json::from_value).transpose()?,
                })
            })
            .collect::<Result<_, serde_json::Error>>()
            .map_err(unreadable)
    }

    async fn source(&self, digest: &str) -> Result<Option<CompositionSource>, ReadModelError> {
        let row = sqlx::query!(
            "SELECT c.quality,
                    (SELECT s.supplier FROM supplied_sbom s WHERE s.artefact_digest = c.artefact_digest
                       AND s.deleted_at IS NULL
                     ORDER BY s.recorded_at, s.sbom_digest LIMIT 1) AS supplier
             FROM artefact_composition c WHERE c.artefact_digest = $1",
            digest,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(row.map(|row| match row.supplier {
            Some(supplier) if row.quality == "unknown" => CompositionSource::Supplied { supplier },
            _ => CompositionSource::Extracted,
        }))
    }
}

impl CompositionProgress for PostgresCompositionRecords {
    async fn has_recorded_composition(&self) -> Result<bool, ReadModelError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM artefact_composition) AS "has_recorded!""#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| ReadModelError(Box::new(error)))
    }
}

impl CompositionActivity for PostgresCompositionRecords {
    async fn undetermined_since(&self, since: OffsetDateTime) -> Result<u64, ReadModelError> {
        let undetermined = sqlx::query_scalar!(
            r#"SELECT count(*) AS "undetermined!" FROM artefact_composition
                WHERE recorded_at >= $1 AND quality <> 'complete'"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(u64::try_from(undetermined).expect("a count is never negative"))
    }
}

impl UndeterminedCompositions for PostgresCompositionRecords {
    async fn undetermined_among(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        let undetermined: Vec<String> = sqlx::query_scalar!(
            "SELECT artefact_digest FROM artefact_composition
              WHERE artefact_digest = ANY($1) AND quality <> 'complete'",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(digests
            .iter()
            .map(|digest| undetermined.contains(digest))
            .collect())
    }
}

impl RecordedCompositions for PostgresCompositionRecords {
    async fn recorded_among(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        let recorded: Vec<String> = sqlx::query_scalar!(
            "SELECT artefact_digest FROM artefact_composition WHERE artefact_digest = ANY($1)",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(digests
            .iter()
            .map(|digest| recorded.contains(digest))
            .collect())
    }
}

impl CompleteCompositions for PostgresCompositionRecords {
    async fn complete_among(&self, digests: &[String]) -> Result<u64, ReadModelError> {
        let complete = sqlx::query_scalar!(
            r#"SELECT count(*) AS "complete!" FROM artefact_composition
                WHERE artefact_digest = ANY($1) AND quality = 'complete'"#,
            digests,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(u64::try_from(complete).expect("a count is never negative"))
    }

    async fn incomplete(&self) -> Result<Vec<IncompleteComposition>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT artefact_digest, quality, reasons FROM artefact_composition
              WHERE quality <> 'complete'"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        rows.into_iter()
            .map(|row| {
                Ok(IncompleteComposition {
                    artefact_digest: row.artefact_digest,
                    quality: read_quality(&row.quality, row.reasons).map_err(unreadable)?,
                })
            })
            .collect()
    }
}
