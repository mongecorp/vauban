//! Which artefacts have a complete composition, and why the others do not: read by another
//! context through composition's contract.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    CompleteCompositions, CompositionQuality, IncompleteComposition, PartialReason, UnknownReason,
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

async fn complete_among(records: &PostgresCompositionRecords, digests: &[String]) -> u64 {
    records
        .complete_among(digests)
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn counts_an_artefact_of_complete_composition_among_those_asked() {
    let records = records().await;
    let complete = recorded(&records, CompositionQuality::Complete).await;

    assert_eq!(complete_among(&records, &[complete]).await, 1);
}

#[tokio::test]
async fn never_counts_an_artefact_of_partial_composition_or_one_not_yet_analysed() {
    let records = records().await;
    let partial = recorded(&records, partial()).await;

    assert_eq!(
        complete_among(&records, &[partial, digest().to_string()]).await,
        0
    );
}

#[tokio::test]
async fn counts_every_artefact_of_complete_composition() {
    let records = records().await;
    let before = records
        .complete()
        .await
        .expect("the read model is readable");

    recorded(&records, CompositionQuality::Complete).await;

    let after = records
        .complete()
        .await
        .expect("the read model is readable");
    assert!(after > before, "{after} after, {before} before");
}

async fn incomplete(records: &PostgresCompositionRecords) -> Vec<IncompleteComposition> {
    records
        .incomplete()
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn names_each_artefact_of_partial_or_unknown_composition_with_why() {
    let records = records().await;
    let partial_artefact = recorded(&records, partial()).await;
    let unknown = CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    };
    let unknown_artefact = recorded(&records, unknown.clone()).await;

    let incomplete = incomplete(&records).await;

    assert!(incomplete.contains(&IncompleteComposition {
        artefact_digest: partial_artefact,
        quality: partial(),
    }));
    assert!(incomplete.contains(&IncompleteComposition {
        artefact_digest: unknown_artefact,
        quality: unknown,
    }));
}

#[tokio::test]
async fn never_names_an_artefact_of_complete_composition_as_incomplete() {
    let records = records().await;
    let complete = recorded(&records, CompositionQuality::Complete).await;

    let incomplete = incomplete(&records).await;

    assert!(
        !incomplete
            .iter()
            .any(|composition| composition.artefact_digest == complete)
    );
}
