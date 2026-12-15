use sqlx::PgPool;

use crate::oci::{Accounted, RecordingTrail};
use vauban_registry::application::declare_repositories;
use vauban_registry::application::port::{DeclarationTurns, Repositories};
use vauban_registry::domain::RepositoryDeclaration;
use vauban_registry::infrastructure::postgres::{PostgresDeclarationTurns, PostgresRepositories};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const STARTS: usize = 16;

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A repository already kept, not enforcing, as a previous start left it.
async fn kept_unenforced(pool: &PgPool) -> String {
    let name = format!("turns/{}", uuid::Uuid::now_v7().simple());
    let declared: RepositoryDeclaration = name.parse().expect("a declaration");
    declare_repositories(
        &PostgresRepositories::new(pool.clone()),
        &RecordingTrail::default(),
        &[declared],
    )
    .await
    .expect("the repository is declared");
    name
}

fn enforcement_accounted(trail: &RecordingTrail, name: &str) -> usize {
    trail
        .accounted()
        .into_iter()
        .filter(|accounted| {
            matches!(accounted, Accounted::EnforcementDeclared { repository, .. } if repository == name)
        })
        .count()
}

#[tokio::test]
async fn starts_applying_one_declaration_at_once_end_in_it_accounting_for_the_change_once() {
    let pool = pool().await;
    let name = kept_unenforced(&pool).await;
    let declared: RepositoryDeclaration = format!("{name};enforce").parse().expect("a declaration");
    let trail = RecordingTrail::default();

    let starts: Vec<_> = (0..STARTS)
        .map(|_| {
            let (trail, declared) = (trail.clone(), declared.clone());
            tokio::spawn(async move {
                let pool = self::pool().await;
                let turns = PostgresDeclarationTurns::new(pool.clone());
                let _turn = turns.exclusive().await.expect("a turn is taken");
                declare_repositories(&PostgresRepositories::new(pool), &trail, &[declared])
                    .await
                    .expect("the declaration is applied");
            })
        })
        .collect();
    for start in starts {
        start.await.expect("the start completes");
    }

    let kept = PostgresRepositories::new(pool)
        .find(&name.parse().expect("a repository name"))
        .await
        .expect("the repositories are readable")
        .expect("kept");
    assert_eq!(
        (
            kept.is_enforcement_enabled(),
            enforcement_accounted(&trail, &name)
        ),
        (true, 1)
    );
}

#[tokio::test]
async fn a_start_waits_for_the_turn_another_holds() {
    let pool = pool().await;
    let turns = PostgresDeclarationTurns::new(pool.clone());
    let held = turns.exclusive().await.expect("a turn is taken");

    let waiting =
        tokio::time::timeout(std::time::Duration::from_millis(200), turns.exclusive()).await;

    assert!(waiting.is_err());
    drop(held);
}
