//! Turns at the finding projection, as one PostgreSQL advisory lock.

use sqlx::{PgPool, Postgres, Transaction};

use crate::application::port::{MatchingError, MatchingTurns};

const FINDING_PROJECTION: i64 = 0x7661_7562_616e_0001;

pub struct PostgresMatchingTurns {
    pool: PgPool,
}

impl PostgresMatchingTurns {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn taken(
        &self,
        lock: &'static str,
    ) -> Result<Transaction<'static, Postgres>, MatchingError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query(lock)
            .bind(FINDING_PROJECTION)
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        Ok(transaction)
    }
}

impl MatchingTurns for PostgresMatchingTurns {
    type Turn = Transaction<'static, Postgres>;

    async fn shared(&self) -> Result<Self::Turn, MatchingError> {
        self.taken("SELECT pg_advisory_xact_lock_shared($1)").await
    }

    async fn exclusive(&self) -> Result<Self::Turn, MatchingError> {
        self.taken("SELECT pg_advisory_xact_lock($1)").await
    }
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
