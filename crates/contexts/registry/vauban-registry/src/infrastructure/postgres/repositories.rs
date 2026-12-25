//! Repositories kept in PostgreSQL.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;

use crate::application::port::{Repositories, RepositoriesError};
use crate::contract::{
    ENFORCEMENT_ENABLED, EnforcementEnabled, REPOSITORY_DECLARED_ITSELF,
    REPOSITORY_HOLDINGS_CHANGED, RepositoryDeclaredItself, RepositoryHoldingsChanged,
};
use crate::domain::{
    Repository, RepositoryId, RepositoryKind, RepositoryName, RepositoryRules, Upstream,
    UpstreamOutcome, UpstreamStanding,
};

const UNIQUE_VIOLATION: &str = "23505";

#[derive(Clone)]
pub struct PostgresRepositories {
    pool: PgPool,
}

impl PostgresRepositories {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The name of the repository kept under `id`, if any.
    pub async fn name_of(
        &self,
        id: RepositoryId,
    ) -> Result<Option<RepositoryName>, RepositoriesError> {
        let name = sqlx::query_scalar!("SELECT name FROM repository WHERE id = $1", id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)?;
        name.map(|name| name.parse().map_err(unavailable))
            .transpose()
    }

    /// Every declared repository, by id and name; none reached below another.
    pub async fn declared(&self) -> Result<Vec<(RepositoryId, RepositoryName)>, RepositoriesError> {
        let rows =
            sqlx::query!("SELECT id, name FROM repository WHERE declared_by IS NULL ORDER BY name")
                .fetch_all(&self.pool)
                .await
                .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    RepositoryId::from_uuid(row.id),
                    row.name.parse().map_err(unavailable)?,
                ))
            })
            .collect()
    }
}

impl PostgresRepositories {
    async fn set_enforcement(
        &self,
        name: &RepositoryName,
        is_enforced: bool,
    ) -> Result<(), RepositoriesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let changed = sqlx::query!(
            "UPDATE repository SET is_enforcement_enabled = $2
              WHERE name = $1 AND is_enforcement_enabled <> $2",
            name.to_string(),
            is_enforced,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        if is_enforced && changed > 0 {
            let enabled = EnforcementEnabled {
                repository: name.to_string(),
            };
            vauban_outbox::enqueue(&mut transaction, ENFORCEMENT_ENABLED, &enabled)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn set_retirement(
        &self,
        name: &RepositoryName,
        is_retired: bool,
    ) -> Result<(), RepositoriesError> {
        sqlx::query!(
            "UPDATE repository SET is_retired = $2 WHERE name = $1",
            name.to_string(),
            is_retired,
        )
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(unavailable)
    }
}

impl PostgresRepositories {
    /// Whether `name` is kept as a repository of an ecosystem this version does not know.
    async fn is_of_an_unknown_ecosystem(&self, name: &str) -> Result<bool, RepositoriesError> {
        let ecosystem =
            sqlx::query_scalar!("SELECT ecosystem FROM repository WHERE name = $1", name)
                .fetch_optional(&self.pool)
                .await
                .map_err(unavailable)?;
        Ok(ecosystem.is_some_and(|ecosystem| known_ecosystem(name, &ecosystem).is_none()))
    }
}

impl Repositories for PostgresRepositories {
    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        let rows = sqlx::query_as!(
            RepositoryRow,
            "SELECT id, name, kind, ecosystem, is_enforcement_enabled, upstream, members,
                    is_immutable, keep_days, keep_last, quota_bytes, declared_enforcement, declared_by,
                    is_retired
             FROM repository WHERE declared_by IS NULL ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        restored_listing(rows)
    }

    async fn upstream_standing(
        &self,
        authority: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        let recorded = sqlx::query!(
            "SELECT upstream_reached_at, upstream_failed_at FROM repository WHERE id = $1",
            authority.as_uuid(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(UpstreamStanding::of(
            recorded.upstream_reached_at,
            recorded.upstream_failed_at,
        ))
    }

    async fn upstream_standings(
        &self,
    ) -> Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError> {
        let rows = sqlx::query!(
            "SELECT id, upstream_reached_at, upstream_failed_at
             FROM repository WHERE kind = 'remote' AND declared_by IS NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    RepositoryId::from_uuid(row.id),
                    UpstreamStanding::of(row.upstream_reached_at, row.upstream_failed_at),
                )
            })
            .collect())
    }

    async fn enable_enforcement(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_enforcement(name, true).await
    }

    async fn disable_enforcement(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_enforcement(name, false).await
    }

    async fn retire(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_retirement(name, true).await
    }

    async fn unretire(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_retirement(name, false).await
    }

    async fn declare_itself(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let changed = sqlx::query!(
            "UPDATE repository AS held
             SET declared_by = NULL, is_retired = false,
                 is_enforcement_enabled = declaring.is_enforcement_enabled
             FROM repository AS declaring
             WHERE held.name = $1 AND declaring.id = held.declared_by",
            name.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        if changed > 0 {
            let repository = name.to_string();
            let declared = RepositoryDeclaredItself {
                repository: repository.clone(),
            };
            vauban_outbox::enqueue(&mut transaction, REPOSITORY_DECLARED_ITSELF, &declared)
                .await
                .map_err(unavailable)?;
            let holdings = RepositoryHoldingsChanged { repository };
            vauban_outbox::enqueue(&mut transaction, REPOSITORY_HOLDINGS_CHANGED, &holdings)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn set_upstream(
        &self,
        name: &RepositoryName,
        upstream: &Upstream,
    ) -> Result<(), RepositoriesError> {
        sqlx::query!(
            "UPDATE repository SET upstream = $2 WHERE name = $1",
            name.to_string(),
            upstream.to_string(),
        )
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(unavailable)
    }

    async fn set_members(
        &self,
        name: &RepositoryName,
        members: &[RepositoryName],
    ) -> Result<(), RepositoriesError> {
        let members: Vec<String> = members.iter().map(ToString::to_string).collect();
        sqlx::query!(
            "UPDATE repository SET members = $2 WHERE name = $1",
            name.to_string(),
            &members,
        )
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(unavailable)
    }

    async fn record_upstream(
        &self,
        authority: RepositoryId,
        outcome: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        let changed = match outcome {
            UpstreamOutcome::Reached => sqlx::query!(
                "UPDATE repository SET upstream_reached_at = now()
                 WHERE id = $1 AND (upstream_reached_at IS NULL
                     OR upstream_failed_at > upstream_reached_at)",
                authority.as_uuid(),
            ),
            UpstreamOutcome::Failed => sqlx::query!(
                "UPDATE repository SET upstream_failed_at = now()
                 WHERE id = $1 AND (upstream_failed_at IS NULL
                     OR upstream_reached_at > upstream_failed_at)",
                authority.as_uuid(),
            ),
        };
        changed
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(unavailable)
    }

    async fn create(&self, repository: &Repository) -> Result<(), RepositoriesError> {
        let inserted = sqlx::query!(
            "INSERT INTO repository
               (id, name, kind, ecosystem, is_enforcement_enabled, upstream, members,
                is_immutable, keep_days, keep_last, quota_bytes, declared_enforcement, declared_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            repository.id().as_uuid(),
            repository.name().to_string(),
            kind_text(repository.kind()),
            ecosystem_text(repository.ecosystem()),
            repository.is_enforcement_enabled(),
            repository.upstream().map(Upstream::to_string),
            members_text(repository) as _,
            repository.rules().is_immutable,
            repository.rules().keep_days.map(count_column),
            repository.rules().keep_last.map(count_column),
            repository.rules().quota.map(size_column),
            repository.rules().enforcement,
            repository.declared_by().map(|declared| declared.as_uuid()),
        )
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error))
                if error.code().as_deref() == Some(UNIQUE_VIOLATION) =>
            {
                Err(RepositoriesError::NameTaken(repository.name().clone()))
            }
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn find(&self, name: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        let row = sqlx::query_as!(
            RepositoryRow,
            "SELECT id, name, kind, ecosystem, is_enforcement_enabled, upstream, members,
                    is_immutable, keep_days, keep_last, quota_bytes, declared_enforcement, declared_by,
                    is_retired
             FROM repository WHERE name = $1",
            name.to_string(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some(mut row) = row else {
            return Ok(None);
        };
        let Some(declared_by) = row.declared_by else {
            return restored(row).map(Some);
        };
        let declared = sqlx::query!(
            "SELECT is_enforcement_enabled, is_retired, is_immutable FROM repository WHERE id = $1",
            declared_by,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)?;
        row.is_enforcement_enabled = declared.is_enforcement_enabled;
        row.is_retired = declared.is_retired;
        let reached = restored(row)?;
        Ok(Some(reached.with_immutable_above(declared.is_immutable)))
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        let rows = sqlx::query!(
            "SELECT held.name, ruling.keep_days, ruling.keep_last
             FROM repository AS held
             JOIN repository AS ruling ON ruling.id = coalesce(held.declared_by, held.id)
             WHERE ruling.keep_days IS NOT NULL OR ruling.keep_last IS NOT NULL"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut retained = Vec::new();
        for row in rows {
            let parsed = row.name.parse().map_err(unavailable)?;
            match self.find(&parsed).await {
                Ok(found) => retained.extend(found.map(|repository| {
                    let rules = RepositoryRules {
                        keep_days: row.keep_days.and_then(count),
                        keep_last: row.keep_last.and_then(count),
                        ..repository.rules()
                    };
                    repository.with_rules(rules)
                })),
                Err(_) if self.is_of_an_unknown_ecosystem(&row.name).await? => {}
                Err(error) => return Err(error),
            }
        }
        Ok(retained)
    }

    async fn set_rules(
        &self,
        name: &RepositoryName,
        rules: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let was_immutable = sqlx::query_scalar!(
            "SELECT is_immutable FROM repository WHERE name = $1 FOR UPDATE",
            name.to_string(),
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!(
            "UPDATE repository
             SET is_immutable = $2, keep_days = $3, keep_last = $4, quota_bytes = $5,
                 declared_enforcement = $6
             WHERE name = $1",
            name.to_string(),
            rules.is_immutable,
            rules.keep_days.map(count_column),
            rules.keep_last.map(count_column),
            rules.quota.map(size_column),
            rules.enforcement,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if was_immutable.is_some_and(|was| was != rules.is_immutable) {
            let changed = RepositoryHoldingsChanged {
                repository: name.to_string(),
            };
            vauban_outbox::enqueue(&mut transaction, REPOSITORY_HOLDINGS_CHANGED, &changed)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }
}

/// A count as its column holds it; one past the column's range is held at the column's limit.
struct RepositoryRow {
    id: uuid::Uuid,
    name: String,
    kind: String,
    ecosystem: String,
    is_enforcement_enabled: bool,
    upstream: Option<String>,
    members: Option<Vec<String>>,
    is_immutable: bool,
    keep_days: Option<i32>,
    keep_last: Option<i32>,
    quota_bytes: Option<i64>,
    declared_enforcement: Option<bool>,
    declared_by: Option<uuid::Uuid>,
    is_retired: bool,
}

fn restored(row: RepositoryRow) -> Result<Repository, RepositoriesError> {
    Ok(Repository::restore(
        RepositoryId::from_uuid(row.id),
        row.name.parse().map_err(unavailable)?,
        kind_from(&row.kind)?,
        ecosystem_from(&row.ecosystem)?,
        row.is_enforcement_enabled,
        row.upstream
            .map(|upstream| upstream.parse().map_err(unavailable))
            .transpose()?,
        row.members
            .unwrap_or_default()
            .iter()
            .map(|member| member.parse().map_err(unavailable))
            .collect::<Result<_, _>>()?,
    )
    .with_declared_by(row.declared_by.map(RepositoryId::from_uuid))
    .with_retirement(row.is_retired)
    .with_rules(RepositoryRules {
        is_immutable: row.is_immutable,
        keep_days: row.keep_days.and_then(count),
        keep_last: row.keep_last.and_then(count),
        quota: row.quota_bytes.and_then(|bytes| u64::try_from(bytes).ok()),
        enforcement: row.declared_enforcement,
    }))
}

fn count_column(count: u32) -> i32 {
    i32::try_from(count).unwrap_or(i32::MAX)
}

fn count(column: i32) -> Option<u32> {
    u32::try_from(column).ok()
}

fn size_column(bytes: u64) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

fn kind_text(kind: RepositoryKind) -> &'static str {
    match kind {
        RepositoryKind::Local => "local",
        RepositoryKind::Remote => "remote",
        RepositoryKind::Virtual => "virtual",
    }
}

/// A virtual repository's members as kept; none for another kind.
fn members_text(repository: &Repository) -> Option<Vec<String>> {
    (repository.kind() == RepositoryKind::Virtual).then(|| {
        repository
            .members()
            .iter()
            .map(ToString::to_string)
            .collect()
    })
}

fn kind_from(text: &str) -> Result<RepositoryKind, RepositoriesError> {
    match text {
        "local" => Ok(RepositoryKind::Local),
        "remote" => Ok(RepositoryKind::Remote),
        "virtual" => Ok(RepositoryKind::Virtual),
        unknown => Err(unrecognised("repository kind", unknown)),
    }
}

pub(super) fn ecosystem_text(ecosystem: Ecosystem) -> &'static str {
    ecosystem.as_str()
}

pub(super) fn ecosystem_from(text: &str) -> Result<Ecosystem, RepositoriesError> {
    text.parse().map_err(|_| unrecognised("ecosystem", text))
}

/// The ecosystem `repository`'s row names; none for one this version does not know, which the
/// log names once.
pub(super) fn known_ecosystem(repository: &str, text: &str) -> Option<Ecosystem> {
    let known = text.parse().ok();
    if known.is_none() && is_first_mention(repository, text) {
        tracing::warn!(
            repository,
            ecosystem = text,
            "a repository of an ecosystem this version does not know is left out"
        );
    }
    known
}

/// Whether `repository`'s unknown `ecosystem` is met for the first time since this process started.
fn is_first_mention(repository: &str, ecosystem: &str) -> bool {
    static MENTIONED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
    MENTIONED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((repository.to_owned(), ecosystem.to_owned()))
}

/// Every listed repository, but those of an ecosystem this version does not know.
fn restored_listing(rows: Vec<RepositoryRow>) -> Result<Vec<Repository>, RepositoriesError> {
    rows.into_iter()
        .filter(|row| known_ecosystem(&row.name, &row.ecosystem).is_some())
        .map(restored)
        .collect()
}

fn unrecognised(what: &str, text: &str) -> RepositoriesError {
    RepositoriesError::Unavailable(format!("unrecognised {what} `{text}` in the database").into())
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RepositoriesError {
    RepositoriesError::Unavailable(Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, ecosystem: &str) -> RepositoryRow {
        RepositoryRow {
            id: uuid::Uuid::now_v7(),
            name: name.to_owned(),
            kind: "local".to_owned(),
            ecosystem: ecosystem.to_owned(),
            is_enforcement_enabled: false,
            upstream: None,
            members: None,
            is_immutable: false,
            keep_days: None,
            keep_last: None,
            quota_bytes: None,
            declared_enforcement: None,
            declared_by: None,
            is_retired: false,
        }
    }

    #[test]
    fn lists_every_repository_but_one_of_an_ecosystem_this_version_does_not_know() {
        let listed = restored_listing(vec![
            row("team/app", "oci"),
            row("team/py", "pypi"),
            row("team/js", "npm"),
        ])
        .expect("the others are listed");

        assert_eq!(
            listed
                .iter()
                .map(|repository| repository.name().to_string())
                .collect::<Vec<_>>(),
            vec!["team/app", "team/js"]
        );
    }

    #[test]
    fn refuses_a_repository_of_an_ecosystem_this_version_does_not_know() {
        assert!(restored(row("team/py", "pypi")).is_err());
    }

    #[test]
    fn knows_no_ecosystem_this_version_does_not() {
        assert_eq!(known_ecosystem("team/py", "pypi"), None);
    }

    #[test]
    fn names_a_repository_of_an_unknown_ecosystem_only_the_first_time() {
        let repository = format!("team/py-{}", uuid::Uuid::now_v7().simple());

        assert_eq!(
            (
                is_first_mention(&repository, "pypi"),
                is_first_mention(&repository, "pypi")
            ),
            (true, false)
        );
    }
}
