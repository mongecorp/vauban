//! Finding an image whatever the repository holding it, among many of both, within its budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_registry::contract::{ArtefactHoldings, HeldMediaTypes};
use vauban_registry::infrastructure::postgres::{PostgresArtefactHoldings, PostgresPlacements};
use vauban_storage::contract::Digest;

use crate::own_database::OwnDatabase;

const BUDGET: Duration = Duration::from_millis(5);
/// Rounds each question has to show it once: other work on the machine only ever adds time to one.
const ROUNDS: usize = 5;
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// 200,000 images, over 2,000 repositories; the digest of one.
async fn many_images_held(pool: &PgPool) -> Digest {
    for step in [
        "INSERT INTO repository (id, name, kind, ecosystem)
         SELECT gen_random_uuid(), format('budget/path-%s', n), 'local', 'oci'
         FROM generate_series(0, 1999) AS n",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), 'sha256:' || encode(sha256(n::text::bytea), 'hex')
         FROM generate_series(1, 200000) AS n",
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         SELECT r.id, a.id, 'application/vnd.oci.image.manifest.v1+json'
         FROM (SELECT id, row_number() OVER () % 2000 AS n FROM artefact) a
         JOIN (SELECT id, row_number() OVER () - 1 AS n FROM repository) r USING (n)",
        "ANALYZE repository, artefact, manifest",
    ] {
        sqlx::query(step)
            .execute(pool)
            .await
            .expect("the images are held");
    }
    let digest: String = sqlx::query_scalar("SELECT digest FROM artefact LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("an image is held");
    digest.parse().expect("a valid digest")
}

#[tokio::test]
async fn an_image_is_found_among_many_repositories_within_the_budget() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let image = many_images_held(&pool).await;
    let placements = PostgresPlacements::new(pool.clone());
    let holdings = PostgresArtefactHoldings::new(pool);

    let (mut pushed_as, mut held) = (Duration::MAX, Duration::MAX);
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let media_types = placements.media_types_of(&image).await;
        pushed_as = pushed_as.min(started.elapsed());
        assert_eq!(media_types.expect("readable"), [IMAGE_MANIFEST]);

        let started = Instant::now();
        let holding = holdings.held(std::slice::from_ref(&image)).await;
        held = held.min(started.elapsed());
        assert_eq!(holding.expect("readable").len(), 1);
    }

    assert!(
        pushed_as < BUDGET && held < BUDGET,
        "what it was pushed as in {pushed_as:?}, where it is held in {held:?}"
    );
}
