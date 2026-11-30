use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::declare_repositories;
use vauban_registry::application::port::Repositories;
use vauban_registry::domain::{RepositoryKind, RepositoryName};
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn repositories() -> PostgresRepositories {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PostgresRepositories::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
}

fn unique_name() -> RepositoryName {
    format!("declared/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a lowercase hex component is a repository name")
}

#[tokio::test]
async fn a_declared_name_becomes_a_local_oci_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, std::slice::from_ref(&name))
        .await
        .unwrap();
    let declared = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(declared.kind(), RepositoryKind::Local);
    assert_eq!(declared.ecosystem(), Ecosystem::Oci);
}

#[tokio::test]
async fn declaring_a_repository_already_kept_changes_nothing() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, std::slice::from_ref(&name))
        .await
        .unwrap();
    let first = repositories.find(&name).await.unwrap();
    declare_repositories(&repositories, std::slice::from_ref(&name))
        .await
        .unwrap();
    assert_eq!(repositories.find(&name).await.unwrap(), first);
}
