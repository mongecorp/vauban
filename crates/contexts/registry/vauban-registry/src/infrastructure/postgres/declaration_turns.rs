//! Turns at applying the repository declaration, as one PostgreSQL advisory lock.

use sqlx::{PgPool, Postgres, Transaction};

use crate::application::port::{DeclarationTurns, RepositoriesError};

const REPOSITORY_DECLARATION: i64 = 0x7661_7562_616e_0002;

pub struct PostgresDeclarationTurns {
    pool: PgPool,
}

impl PostgresDeclarationTurns {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl DeclarationTurns for PostgresDeclarationTurns {
    type Turn = Transaction<'static, Postgres>;

    async fn exclusive(&self) -> Result<Self::Turn, RepositoriesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(REPOSITORY_DECLARATION)
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        Ok(transaction)
    }
}

fn unavailable(error: sqlx::Error) -> RepositoriesError {
    RepositoriesError::Unavailable(Box::new(error))
}
