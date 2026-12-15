//! The findings register as PostgreSQL keeps it: advisories most widespread first, read a page at
//! a time, and the components each affects.

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{
    AffectedComponent, Findings, FindingsRegister, FoundAdvisory, RegisterCursor,
};
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::PostgresFindings;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn finding(digest: &str, feed: &str, advisory: &str, component: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: component.to_owned(),
        path: format!("/app/node_modules/{component}/package.json"),
        feed: feed.to_owned(),
        advisory_id: advisory.to_owned(),
        severity: Some("HIGH".to_owned()),
        fixed_version: None,
    }
}

/// Where a page of the register starts, just before every advisory of `feed` affecting `affected`
/// artefacts.
fn before(feed: &str, affected: u64) -> RegisterCursor {
    RegisterCursor {
        affected,
        feed: feed.to_owned(),
        advisory: String::new(),
    }
}

#[tokio::test]
async fn reads_an_advisory_with_the_artefacts_it_affects_its_severity_and_whether_a_fix_exists() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (feed, advisory, app) = (unique("feed"), unique("GHSA"), unique("sha256:app"));
    let mut fixed = finding(&app, &feed, &advisory, "right-pad");
    fixed.fixed_version = Some("1.0.1".to_owned());
    findings
        .replace(
            &app,
            1,
            &[finding(&app, &feed, &advisory, "left-pad"), fixed],
        )
        .await
        .unwrap();

    let page = findings.page(Some(&before(&feed, 1)), 1).await.unwrap();

    assert_eq!(
        page,
        vec![FoundAdvisory {
            feed,
            advisory,
            severity: Some("HIGH".to_owned()),
            is_fix_available: true,
            affected: 1,
        }]
    );
}

#[tokio::test]
async fn reads_on_after_the_advisory_a_page_ended_on() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let feed = unique("feed");
    let (first, second, app) = (unique("GHSA"), unique("GHSA"), unique("sha256:app"));
    findings
        .replace(
            &app,
            1,
            &[
                finding(&app, &feed, &first, "left-pad"),
                finding(&app, &feed, &second, "left-pad"),
            ],
        )
        .await
        .unwrap();
    let ended_on = RegisterCursor {
        affected: 1,
        feed: feed.clone(),
        advisory: first.clone(),
    };

    let page = findings.page(Some(&ended_on), 1).await.unwrap();

    assert_eq!(
        page.iter()
            .map(|found| found.advisory.clone())
            .collect::<Vec<_>>(),
        vec![second]
    );
}

#[tokio::test]
async fn reads_each_component_of_each_artefact_an_advisory_affects() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let (app, base) = (
        "sha256:app-".to_owned() + &unique("a"),
        "sha256:base-".to_owned() + &unique("b"),
    );
    findings
        .replace(
            &app,
            1,
            &[
                finding(&app, &feed, &advisory, "left-pad"),
                finding(&app, &feed, &advisory, "right-pad"),
            ],
        )
        .await
        .unwrap();
    findings
        .replace(&base, 1, &[finding(&base, &feed, &advisory, "left-pad")])
        .await
        .unwrap();

    let affected = findings.affected(&feed, &advisory).await.unwrap();

    assert_eq!(
        affected,
        vec![
            AffectedComponent {
                digest: app.clone(),
                component: "left-pad".to_owned()
            },
            AffectedComponent {
                digest: app,
                component: "right-pad".to_owned()
            },
            AffectedComponent {
                digest: base,
                component: "left-pad".to_owned()
            },
        ]
    );
}
