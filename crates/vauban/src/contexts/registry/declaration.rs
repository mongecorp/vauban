//! The repository declaration, applied by `serve` at start and by `maintain --apply-declaration`.

use sqlx::PgPool;
use vauban_identity::application::{Grants, Holder, LocalAuthorisation, declare_repository_grants};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Resource};
use vauban_registry::application::port::{DeclarationTurns, Repositories};
use vauban_registry::application::{
    Retirements, declare_repositories, retire_undeclared_repositories,
};
use vauban_registry::domain::{RepositoryDeclaration, RepositoryName};
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::postgres::{PostgresDeclarationTurns, PostgresRepositories};

/// Applies the repository declaration in one turn: declares each repository, retires those it no
/// longer names, and declares their grants. A declaration naming no repository applies nothing.
pub async fn apply_repository_declaration(
    pool: &PgPool,
    audit: &PostgresAudit,
    declared: &[RepositoryDeclaration],
) -> Result<(), Box<dyn std::error::Error>> {
    if declared.is_empty() {
        eprintln!("vauban: the repository declaration names no repository; nothing applied");
        return Ok(());
    }
    let repositories = PostgresRepositories::new(pool.clone());
    let grants = PostgresGrants::new(pool.clone());
    let trail = AuditedTrail::new(
        CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
        audit.clone(),
    );
    let turn = PostgresDeclarationTurns::new(pool.clone())
        .exclusive()
        .await?;
    declare_repositories(&repositories, &trail, declared).await?;
    let retirements = retire_undeclared_repositories(&repositories, &trail, declared).await?;
    say_applied(declared, &retirements);
    let mut ids = Vec::with_capacity(declared.len());
    for repository in declared {
        ids.push(kept_id(&repositories, &repository.name).await?);
    }
    grants.forget_awaited_beyond(&ids).await?;
    for (repository, id) in declared.iter().zip(ids) {
        declare_grants(&grants, repository, Resource::repository(id)).await?;
    }
    drop(turn);
    Ok(())
}

fn say_applied(declared: &[RepositoryDeclaration], retirements: &Retirements) {
    let names = declared.iter().map(|repository| &repository.name);
    println!("vauban: declared {}", listed(names));
    if !retirements.retired.is_empty() {
        println!(
            "vauban: retired {}, which the declaration no longer names",
            listed(&retirements.retired)
        );
    }
    if !retirements.returned.is_empty() {
        println!(
            "vauban: returned {} to service, which the declaration names again",
            listed(&retirements.returned)
        );
    }
}

fn listed<'a>(names: impl IntoIterator<Item = &'a RepositoryName>) -> String {
    let quoted: Vec<String> = names.into_iter().map(|name| format!("`{name}`")).collect();
    quoted.join(", ")
}

async fn kept_id(
    repositories: &PostgresRepositories,
    declared: &RepositoryName,
) -> Result<uuid::Uuid, Box<dyn std::error::Error>> {
    let kept = repositories
        .find(declared)
        .await?
        .ok_or("a repository just declared is kept")?;
    Ok(kept.id().as_uuid())
}

/// Makes a declared repository's grants what its declaration says, naming those nobody holds yet.
async fn declare_grants(
    grants: &PostgresGrants,
    declared: &RepositoryDeclaration,
    repository: Resource,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut holders: Vec<(Action, Holder)> = declared
        .grants
        .iter()
        .flat_map(|(action, names)| {
            names
                .iter()
                .map(|name| (*action, Holder::Named(name.clone())))
        })
        .collect();
    if declared.is_anonymous_readable {
        holders.push((Action::Read, Holder::Anyone));
    }
    let unheld = declare_repository_grants(grants, repository, &holders).await?;
    for name in unheld {
        eprintln!(
            "vauban: `{}` grants to `{name}`, a name nobody holds yet; given once somebody does",
            declared.name
        );
    }
    Ok(())
}
