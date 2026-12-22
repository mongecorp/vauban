//! An index kept before this release is known to list what it was pushed over, so retention and
//! promotions treat it as one kept since.

use crate::own_database::OwnDatabase;

const KEPT_SO_FAR: &str =
    include_str!("../../../../migrations/20270126110000_listed_manifests_kept_so_far.sql");
/// An index of two images and an image of one layer, as the previous release recorded them.
const KEPT_BEFORE: &str = "
    SET search_path TO vauban;
    INSERT INTO repository (id, name, kind, ecosystem)
    VALUES ('00000000-0000-0000-0000-000000000001', 'team/app', 'local', 'oci');
    INSERT INTO artefact (id, digest)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'sha256:index'),
           ('00000000-0000-0000-0000-00000000000b', 'sha256:amd64');
    INSERT INTO blob (digest)
    VALUES ('sha256:index'), ('sha256:amd64'), ('sha256:arm64'), ('sha256:layer');
    INSERT INTO manifest (repository_id, artefact_id, media_type)
    VALUES ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-00000000000a',
            'application/vnd.oci.image.index.v1+json'),
           ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-00000000000b',
            'application/vnd.oci.image.manifest.v1+json');
    INSERT INTO manifest_reference (repository_id, artefact_id, blob_digest)
    SELECT '00000000-0000-0000-0000-000000000001', artefact.id, counted.digest
      FROM (VALUES ('sha256:index', 'sha256:index'), ('sha256:index', 'sha256:amd64'),
                   ('sha256:index', 'sha256:arm64'), ('sha256:amd64', 'sha256:amd64'),
                   ('sha256:amd64', 'sha256:layer')) AS counted (by, digest)
      JOIN artefact ON artefact.digest = counted.by;
";

async fn listed(database: &OwnDatabase) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT artefact.digest, listed_manifest.digest FROM listed_manifest
         JOIN artefact ON artefact.id = listed_manifest.artefact_id ORDER BY 2",
    )
    .fetch_all(&database.pool().await)
    .await
    .expect("what indexes list is readable")
}

#[tokio::test]
async fn an_index_kept_before_lists_its_images_and_an_image_lists_nothing() {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(KEPT_BEFORE).await;

    let migration = format!("SET search_path TO vauban; {KEPT_SO_FAR}");
    database.as_superuser(&migration).await;

    let of_the_index = |digest: &str| ("sha256:index".to_owned(), digest.to_owned());
    assert_eq!(
        listed(&database).await,
        [of_the_index("sha256:amd64"), of_the_index("sha256:arm64")]
    );
}

#[tokio::test]
async fn an_index_deleted_meanwhile_is_passed_over() {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(KEPT_BEFORE).await;
    let mut deletion = database.pool().await.begin().await.expect("a transaction");
    sqlx::query("DELETE FROM manifest WHERE media_type LIKE '%index%'")
        .execute(&mut *deletion)
        .await
        .expect("the index is deleted");

    let migration = format!("SET search_path TO vauban; {KEPT_SO_FAR}");
    tokio::join!(database.as_superuser(&migration), async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        deletion.commit().await.expect("the deletion commits");
    });

    assert_eq!(listed(&database).await, []);
}
