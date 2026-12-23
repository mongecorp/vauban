//! The room a rebuild of the findings has on the PostgreSQL volume, by the size declared for it.

use std::num::NonZeroU64;

use sqlx::PgPool;
use vauban_intel::application::port::{MatchingError, RoomToRebuild};
use vauban_preflight::{RebuildSizes, headroom_gap, rebuild_sizes};

pub struct DeclaredStorage {
    pool: PgPool,
    bytes: Option<NonZeroU64>,
}

impl DeclaredStorage {
    pub fn new(pool: PgPool, bytes: Option<NonZeroU64>) -> Self {
        Self { pool, bytes }
    }

    async fn sizes(&self) -> Result<RebuildSizes, sqlx::Error> {
        rebuild_sizes(&mut *self.pool.acquire().await?).await
    }
}

impl RoomToRebuild for DeclaredStorage {
    async fn check(&self) -> Result<(), MatchingError> {
        let sizes = self
            .sizes()
            .await
            .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        match self.bytes {
            Some(declared) => fits(declared.get(), sizes),
            None => {
                println!(
                    "vauban maintain: a findings rebuild starts and may need {} bytes more than \
                     the {} the database holds; VAUBAN_DATABASE_STORAGE_BYTES is unset, so \
                     whether the volume has them is not checked",
                    sizes.rebuild, sizes.database
                );
                Ok(())
            }
        }
    }
}

fn fits(declared: u64, sizes: RebuildSizes) -> Result<(), MatchingError> {
    match headroom_gap(declared, sizes) {
        None => Ok(()),
        Some(gap) => Err(MatchingError::NoRoomToRebuild(format!(
            "no {}, {}. The next run tries again; until then the findings in use stay, and new \
             advisories are still matched into them",
            gap.prerequisite, gap.remedy
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZES: RebuildSizes = RebuildSizes {
        database: 900,
        rebuild: 200,
    };

    #[test]
    fn a_rebuild_the_declared_storage_cannot_hold_is_refused_with_the_sizes_and_what_to_do() {
        let refused = fits(1_000, SIZES).expect_err("100 bytes free cannot hold 200");

        assert_eq!(
            refused.to_string(),
            "the findings are not rebuilt: no room for a second finding table, the database holds \
             900 of the 1000 bytes declared in VAUBAN_DATABASE_STORAGE_BYTES, and a rebuild needs \
             200 more beside it: grow the volume, or declare its real size. The next run tries \
             again; until then the findings in use stay, and new advisories are still matched \
             into them"
        );
    }

    #[test]
    fn a_rebuild_the_declared_storage_holds_is_not_refused() {
        assert!(fits(1_100, SIZES).is_ok());
    }
}
