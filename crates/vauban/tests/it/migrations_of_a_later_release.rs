//! An install goes back one release over the schema the later one migrated, which stays as it is.

use std::process::Output;

use crate::own_database::OwnDatabase;

const BY_A_LATER_RELEASE: &str = "
    INSERT INTO vauban._sqlx_migrations (version, description, success, checksum, execution_time)
    VALUES (99990101000000, 'a later release', true, ''::bytea, 0),
           (99990102000000, 'a later release again', true, ''::bytea, 0);
";
const UNKNOWN_AMONG_THE_KNOWN: &str = "
    INSERT INTO vauban._sqlx_migrations (version, description, success, checksum, execution_time)
    VALUES (20270113110001, 'no release has it', true, ''::bytea, 0);
";
const CHANGED_SINCE: &str = "
    UPDATE vauban._sqlx_migrations SET checksum = ''::bytea WHERE version = 20270113110000;
";
const AN_INDEX_LEFT_UNFINISHED: &str = "
    UPDATE pg_index SET indisvalid = false
    WHERE indexrelid = 'vauban.manifest_reference_by_blob'::regclass;
";

async fn migrated_over(schema: &[&str]) -> Output {
    let database = OwnDatabase::migrated().await;
    for change in schema {
        database.as_superuser(change).await;
    }
    database
        .vauban("migrate")
        .output()
        .expect("vauban migrate runs")
}

fn said(output: &[u8]) -> String {
    String::from_utf8_lossy(output).into_owned()
}

#[tokio::test]
async fn runs_over_the_schema_of_a_later_release_and_says_how_far_back_is_supported() {
    let run = migrated_over(&[BY_A_LATER_RELEASE]).await;

    let said = said(&run.stdout);
    assert!(run.status.success(), "{run:?}");
    assert!(
        said.contains("migrations this one does not know: 2")
            && said.contains("one release back is supported"),
        "{said}"
    );
}

#[tokio::test]
async fn refuses_a_migration_unknown_among_those_it_knows() {
    let run = migrated_over(&[BY_A_LATER_RELEASE, UNKNOWN_AMONG_THE_KNOWN]).await;

    assert!(!run.status.success(), "{run:?}");
    assert!(said(&run.stderr).contains("missing"), "{run:?}");
}

#[tokio::test]
async fn refuses_a_migration_whose_content_changed_under_a_later_release_too() {
    let run = migrated_over(&[BY_A_LATER_RELEASE, CHANGED_SINCE]).await;

    assert!(!run.status.success(), "{run:?}");
    assert!(said(&run.stderr).contains("20270113110000"), "{run:?}");
}

#[tokio::test]
async fn refuses_an_index_a_later_release_left_unfinished() {
    let run = migrated_over(&[BY_A_LATER_RELEASE, AN_INDEX_LEFT_UNFINISHED]).await;

    assert!(!run.status.success(), "{run:?}");
    assert!(
        said(&run.stderr).contains("manifest_reference_by_blob"),
        "{run:?}"
    );
}
