//! Which of the artefacts asked have their composition recorded undetermined: read a page at a
//! time by another context through composition's contract.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    CompositionQuality, PartialReason, RecordedCompositions, UndeterminedCompositions,
    UnknownReason,
};
use vauban_composition::domain::Composition;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn records() -> PostgresCompositionRecords {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresCompositionRecords::new(pool)
}

fn digest() -> Digest {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest")
}

async fn recorded(records: &PostgresCompositionRecords, quality: CompositionQuality) -> String {
    let artefact = digest();
    let composition = Composition {
        quality,
        occurrences: Vec::new(),
    };
    records
        .record(
            "team/app",
            crate::support::IMAGE_MANIFEST,
            &artefact,
            &composition,
            None,
        )
        .await
        .expect("the composition is recorded");
    artefact.to_string()
}

fn partial() -> CompositionQuality {
    CompositionQuality::Partial {
        reasons: vec![PartialReason {
            path: "/var/lib/rpm/rpmdb.sqlite".to_owned(),
            detail: "unreadable".to_owned(),
        }],
    }
}

#[tokio::test]
async fn says_of_each_artefact_asked_whether_its_composition_is_undetermined_in_the_order_asked() {
    let records = records().await;
    let complete = recorded(&records, CompositionQuality::Complete).await;
    let partial = recorded(&records, partial()).await;
    let unknown = recorded(
        &records,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
    )
    .await;
    let not_yet_composed = digest().to_string();

    let undetermined = records
        .undetermined_among(&[unknown, complete, not_yet_composed, partial])
        .await
        .expect("the read model is readable");

    assert_eq!(undetermined, vec![true, false, false, true]);
}

#[tokio::test]
async fn says_of_each_artefact_asked_whether_a_composition_is_recorded_in_the_order_asked() {
    let records = records().await;
    let complete = recorded(&records, CompositionQuality::Complete).await;
    let partial = recorded(&records, partial()).await;
    let not_yet_composed = digest().to_string();

    let recorded = records
        .recorded_among(&[not_yet_composed, complete, partial])
        .await
        .expect("the read model is readable");

    assert_eq!(recorded, vec![false, true, true]);
}
