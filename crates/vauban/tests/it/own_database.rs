//! A migrated database of one spec's own, where nothing another spec runs can judge, take or clear
//! what it waits for.

use std::process::Command;
use std::time::{Duration, Instant};

use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use tokio::sync::OnceCell;
use uuid::Uuid;

/// The cluster's superuser, as `just up` and CI start it: no role of Vauban's may create a database.
const SUPERUSER: &str = "postgres:postgres";
const ROLES: &str = include_str!("../../../../deploy/local/initdb/01-roles.sql");

/// Migrating asks for everything held to be judged again, which would answer for a spec's own event.
const FORGET_WHAT_MIGRATING_ASKED_FOR: &str = "DELETE FROM vauban.outbox";

/// What every spec's database is a copy of, migrated afresh by each run and left for the next to replace.
const TEMPLATE: &str = "spec_template";
static TEMPLATE_READY: OnceCell<()> = OnceCell::const_new();

const DELIVERED_WITHIN: Duration = Duration::from_secs(60);

pub struct OwnDatabase {
    name: String,
}

impl OwnDatabase {
    pub async fn migrated() -> Self {
        let database = Self::just_installed().await;
        execute(&database.name, FORGET_WHAT_MIGRATING_ASKED_FOR.to_owned()).await;
        database
    }

    /// The same, still holding what migrating asks `work` for.
    pub async fn just_installed() -> Self {
        TEMPLATE_READY.get_or_init(replace_the_template).await;
        Self::copied_from(TEMPLATE).await
    }

    async fn copied_from(template: &str) -> Self {
        let name = format!("spec_{}", Uuid::now_v7().simple());
        let copy = format!("CREATE DATABASE {name} TEMPLATE {template}");
        execute("postgres", copy).await;
        Self { name }
    }

    /// The `vauban` command `name`, on this database alone.
    pub fn vauban(&self, name: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vauban"));
        command
            .arg(name)
            .env("DATABASE_URL", self.app_url())
            .env("VAUBAN_MIGRATION_DATABASE_URL", self.migration_url())
            .env(
                "VAUBAN_AUDIT_DATABASE_URL",
                self.url("vauban_audit_writer:audit_pw"),
            );
        command
    }

    /// Runs `statements` on this database as the cluster's superuser.
    pub async fn as_superuser(&self, statements: &str) {
        execute(&self.name, statements.to_owned()).await;
    }

    /// Ends every session of Vauban's roles on this database and lets none open again.
    pub async fn closes_to_vauban(&self) {
        let statements = format!(
            "REVOKE CONNECT ON DATABASE {} FROM PUBLIC;
             SELECT pg_terminate_backend(pid) FROM pg_stat_activity
              WHERE datname = current_database() AND pid <> pg_backend_pid();",
            self.name
        );
        self.as_superuser(&statements).await;
    }

    pub async fn pool(&self) -> PgPool {
        PgPool::connect(&self.app_url())
            .await
            .expect("the spec's own database")
    }

    /// Completes once `work` has nothing left to deliver.
    pub async fn all_delivered(&self) {
        let pool = self.pool().await;
        let started = Instant::now();
        loop {
            let is_work_left: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM outbox WHERE available_at <= now())",
            )
            .fetch_one(&pool)
            .await
            .expect("the outbox is readable");
            if !is_work_left {
                return;
            }
            assert!(started.elapsed() < DELIVERED_WITHIN, "never all delivered");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The address the application reaches this database at.
    pub fn app_url(&self) -> String {
        self.url("vauban_app:app_pw")
    }

    /// The address migrations reach this database at.
    /// The address the audit writer reaches this database at.
    pub fn audit_url(&self) -> String {
        self.url("vauban_audit_writer:audit_pw")
    }

    pub fn migration_url(&self) -> String {
        self.url("vauban_migration:migration_pw")
    }

    fn url(&self, credentials: &str) -> String {
        url_of(credentials, &self.name)
    }
}

impl Drop for OwnDatabase {
    fn drop(&mut self) {
        let drop = format!("DROP DATABASE {} WITH (FORCE)", self.name);
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("a runtime to drop the database in")
                .block_on(execute("postgres", drop));
        })
        .join();
        if dropped.is_err() {
            eprintln!("the database {} was left behind", self.name);
        }
    }
}

/// Migrated under another name first, so a run beside this one never copies a half-migrated template.
async fn replace_the_template() {
    let database = OwnDatabase::copied_from("template1").await;
    execute(&database.name, schema()).await;
    let migrated = database
        .vauban("migrate")
        .output()
        .expect("vauban migrate runs");
    assert!(migrated.status.success(), "{migrated:?}");
    let drop_the_last = format!("DROP DATABASE IF EXISTS {TEMPLATE} WITH (FORCE)");
    execute("postgres", drop_the_last).await;
    let rename = format!("ALTER DATABASE {} RENAME TO {TEMPLATE}", database.name);
    execute("postgres", rename).await;
    std::mem::forget(database);
}

/// The schema and its grants; the roles are the cluster's, and already there.
fn schema() -> String {
    ROLES
        .lines()
        .filter(|line| line.starts_with("CREATE SCHEMA") || line.starts_with("GRANT"))
        .collect()
}

async fn execute(database: &str, statements: String) {
    let mut session = PgConnection::connect(&url_of(SUPERUSER, database))
        .await
        .expect("the cluster `just up` starts");
    sqlx::raw_sql(AssertSqlSafe(statements))
        .execute(&mut session)
        .await
        .expect("the superuser may create and drop a database");
}

fn url_of(credentials: &str, database: &str) -> String {
    format!("postgres://{credentials}@localhost:5432/{database}")
}
