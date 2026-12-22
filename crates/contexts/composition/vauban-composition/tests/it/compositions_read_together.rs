//! A page of artefacts read through composition's contract at once answers what each artefact's
//! read alone answers.

use std::collections::HashMap;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    ArtefactCompositions, CompositionQuality, Licence, PartialReason, UnknownReason,
};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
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

fn at(name: &str, path: &str) -> Occurrence {
    Occurrence {
        component: Component {
            package_type: PackageType::Npm,
            namespace: None,
            name: format!("{name}-{}", Uuid::now_v7().simple()),
            version: "1.0.0".to_owned(),
            architecture: None,
            distro: None,
            licence: Licence::Expression("MIT".to_owned()),
            source: None,
        },
        path: path.to_owned(),
        layer: digest(),
    }
}

async fn recorded(
    records: &PostgresCompositionRecords,
    quality: CompositionQuality,
    occurrences: Vec<Occurrence>,
) -> String {
    let artefact = digest();
    records
        .record(
            "team/app",
            crate::support::IMAGE_MANIFEST,
            &artefact,
            &Composition {
                quality,
                occurrences,
            },
            None,
        )
        .await
        .expect("the composition is recorded");
    artefact.to_string()
}

/// Complete with two occurrences recorded out of order, partial, unknown, and never composed.
async fn a_page(records: &PostgresCompositionRecords) -> Vec<String> {
    let complete = recorded(
        records,
        CompositionQuality::Complete,
        vec![
            at("zeta", "/app/node_modules/zeta/package.json"),
            at("alpha", "/app/node_modules/alpha/package.json"),
        ],
    )
    .await;
    let partial = recorded(
        records,
        CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "/var/lib/rpm/rpmdb.sqlite".to_owned(),
                detail: "unreadable".to_owned(),
            }],
        },
        vec![],
    )
    .await;
    let unknown = recorded(
        records,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
        vec![],
    )
    .await;
    vec![complete, partial, unknown, digest().to_string()]
}

#[tokio::test]
async fn the_quality_of_a_page_is_each_artefact_s_alone() {
    let records = records().await;
    let page = a_page(&records).await;

    let together = records
        .quality_among(&page)
        .await
        .expect("the read model is readable");

    let mut alone = HashMap::new();
    for digest in &page {
        if let Some(quality) = records.quality(digest).await.expect("readable") {
            alone.insert(digest.clone(), quality);
        }
    }
    assert_eq!(together, alone);
}

#[tokio::test]
async fn the_occurrences_of_a_page_are_each_artefact_s_alone_in_the_same_order() {
    let records = records().await;
    let page = a_page(&records).await;

    let together = records
        .occurrences_among(&page)
        .await
        .expect("the read model is readable");

    let mut alone = HashMap::new();
    for digest in &page {
        let occurrences = records.occurrences(digest).await.expect("readable");
        if !occurrences.is_empty() {
            alone.insert(digest.clone(), occurrences);
        }
    }
    assert_eq!(together, alone);
}
