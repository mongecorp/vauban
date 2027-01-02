//! The index files a remote Cargo repository keeps from its upstream.

use std::time::Duration;

use sqlx::PgPool;
use vauban_ecosystem::contract::CrateName;
use vauban_memory_budget::{MemoryBudget, Share};

use crate::application::port::{IndexFile, IndexFiles, IndexFilesError};
use crate::domain::RepositoryName;
use crate::infrastructure::held_bytes::holding;

/// How many times over a file is held at most while it is read: in the connection's buffers, as they
/// grow, then in its row and out of it.
const HELD_TO_READ: usize = 5;
/// The same while it is written, beside the file itself: among what is asked, then as it is sent.
const HELD_TO_WRITE: usize = 2;

pub struct PostgresIndexFiles {
    pool: PgPool,
    memory: MemoryBudget,
}

impl PostgresIndexFiles {
    /// Takes the memory the files it reads are held in from `memory`.
    pub fn new(pool: PgPool, memory: MemoryBudget) -> Self {
        Self { pool, memory }
    }

    /// A share of `bytes`, or of half the budget where that is less, so that the largest file passes.
    async fn share(&self, bytes: usize) -> Result<Share, IndexFilesError> {
        let most = self.memory.largest_to_store();
        self.memory
            .share(bytes.min(most))
            .await
            .map_err(unavailable)
    }

    async fn size(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
    ) -> Result<Option<usize>, IndexFilesError> {
        let size = sqlx::query_scalar!(
            r#"SELECT octet_length(f.content) AS "size!"
                 FROM upstream_index_file f
                 JOIN repository r ON r.id = f.repository_id
                WHERE r.name = $1 AND f.crate_name = $2"#,
            repository.to_string(),
            crate_name.as_str(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(size.and_then(|size| usize::try_from(size).ok()))
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> IndexFilesError {
    IndexFilesError(Box::new(error))
}

impl IndexFiles for PostgresIndexFiles {
    async fn kept(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
    ) -> Result<Option<IndexFile>, IndexFilesError> {
        let Some(size) = self.size(repository, crate_name).await? else {
            return Ok(None);
        };
        let mut share = self.share(HELD_TO_READ * size).await?;
        let read = sqlx::query!(
            "SELECT f.content, f.entity_tag
               FROM upstream_index_file f
               JOIN repository r ON r.id = f.repository_id
              WHERE r.name = $1 AND f.crate_name = $2",
            repository.to_string(),
            crate_name.as_str(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(read.map(|read| {
            share.shrink_to(read.content.len());
            IndexFile {
                content: holding(read.content, share),
                entity_tag: read.entity_tag,
            }
        }))
    }

    async fn keep(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
        file: &IndexFile,
    ) -> Result<(), IndexFilesError> {
        let _share = self.share(HELD_TO_WRITE * file.content.len()).await?;
        sqlx::query!(
            "INSERT INTO upstream_index_file (repository_id, crate_name, content, entity_tag)
             SELECT id, $2, $3, $4 FROM repository WHERE name = $1
             ON CONFLICT (repository_id, crate_name)
             DO UPDATE SET content = EXCLUDED.content, entity_tag = EXCLUDED.entity_tag,
                           asked_at = now()",
            repository.to_string(),
            crate_name.as_str(),
            &file.content[..],
            file.entity_tag,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn claim_read(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
        fresh_for: Duration,
    ) -> Result<bool, IndexFilesError> {
        let claimed = sqlx::query!(
            "UPDATE upstream_index_file f SET asked_at = now()
               FROM repository r
              WHERE r.id = f.repository_id AND r.name = $1 AND f.crate_name = $2
                AND f.asked_at < now() - make_interval(secs => $3)",
            repository.to_string(),
            crate_name.as_str(),
            fresh_for.as_secs_f64(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(claimed.rows_affected() > 0)
    }
}
