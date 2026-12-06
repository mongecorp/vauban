//! Denials, each under its permanent reference (V-M).

use sqlx::PgPool;

use super::verdict_cache::denial_under;
use crate::application::port::{Denials, DenialsError};
use crate::domain::Denial;

pub struct PostgresDenials {
    pool: PgPool,
}

impl PostgresDenials {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Denials for PostgresDenials {
    async fn find(&self, reference: &str) -> Result<Option<Denial>, DenialsError> {
        denial_under(&self.pool, reference)
            .await
            .map_err(|error| DenialsError::Unavailable(Box::new(error)))
    }
}
