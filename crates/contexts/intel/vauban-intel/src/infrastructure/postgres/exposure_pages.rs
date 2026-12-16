//! The next page of refreshing what artefacts count toward, asked for through the outbox.

use sqlx::PgPool;

use crate::application::port::{ExposureError, ExposurePageQueue};
use crate::contract::{
    EXPOSURE_REBUILD_REQUESTED, ExposureRebuildRequested, REPOSITORY_EXPOSURE_PAGE,
    RepositoryExposurePage,
};

pub struct PostgresExposurePages {
    pool: PgPool,
}

impl PostgresExposurePages {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl ExposurePageQueue for PostgresExposurePages {
    async fn continue_repository(
        &self,
        next: &RepositoryExposurePage,
    ) -> Result<(), ExposureError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, REPOSITORY_EXPOSURE_PAGE, next)
            .await
            .map_err(unavailable)
    }

    async fn continue_rebuild(&self, next: &ExposureRebuildRequested) -> Result<(), ExposureError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, EXPOSURE_REBUILD_REQUESTED, next)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> ExposureError {
    ExposureError::Unavailable(Box::new(error))
}
