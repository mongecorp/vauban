//! Applying the declaration of 500 repositories whose access grants 500 people through 50 groups,
//! each group of 10 declared once.

use std::time::{Duration, Instant};

use crate::own_database::OwnDatabase;

const REPOSITORIES: usize = 500;
const PEOPLE: usize = 500;
const GROUPS: usize = 50;
const BUDGET: Duration = Duration::from_secs(60);

/// The repositories, by name alone.
fn repositories() -> String {
    (0..REPOSITORIES)
        .map(|at| format!("team/app-{at}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Each group of ten people declared once, and each repository read by two groups and written by
/// the first.
fn access() -> serde_json::Value {
    let groups: serde_json::Map<String, serde_json::Value> = (0..GROUPS)
        .map(|at| {
            let members: Vec<String> = (0..PEOPLE / GROUPS)
                .map(|member| format!("person-{}", at * (PEOPLE / GROUPS) + member))
                .collect();
            (format!("group-{at}"), serde_json::json!(members))
        })
        .collect();
    let repositories: serde_json::Map<String, serde_json::Value> = (0..REPOSITORIES)
        .map(|at| {
            let (first, second) = (at % GROUPS, (at + 1) % GROUPS);
            let read = [format!("@group-{first}"), format!("@group-{second}")];
            let rights = serde_json::json!({ "read": read, "write": [format!("@group-{first}")] });
            (format!("team/app-{at}"), rights)
        })
        .collect();
    serde_json::json!({ "groups": groups, "repositories": repositories })
}

#[tokio::test]
async fn declares_500_repositories_for_500_people_in_50_groups_within_a_minute() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    sqlx::query(
        "INSERT INTO principal (id, name)
         SELECT gen_random_uuid(), 'person-' || n FROM generate_series(0, $1 - 1) AS n",
    )
    .bind(i64::try_from(PEOPLE).expect("a small count"))
    .execute(&pool)
    .await
    .expect("the people are kept");
    let (repositories, access) = (repositories(), access().to_string());
    eprintln!(
        "budget: VAUBAN_REPOSITORIES holds {} bytes, the access file {}",
        repositories.len(),
        access.len()
    );
    let file = std::env::temp_dir().join(format!("access-{}.json", uuid::Uuid::now_v7().simple()));
    std::fs::write(&file, access).expect("the access file is written");

    let started = Instant::now();
    let applied = database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", repositories)
        .env("VAUBAN_ACCESS_FILE", &file)
        .output()
        .expect("vauban maintain runs");
    let taken = started.elapsed();

    let granted: i64 =
        sqlx::query_scalar("SELECT count(*) FROM permission_grant WHERE repository IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("the grants are readable");
    let each = i64::try_from(REPOSITORIES * 3 * PEOPLE / GROUPS).expect("a small count");
    assert!(
        applied.status.success() && granted == each && taken < BUDGET,
        "{taken:?}, {granted} grants of {each}: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
}
