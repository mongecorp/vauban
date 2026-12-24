//! The repository declaration, applied by `serve` at start and by `maintain --apply-declaration`.

use sqlx::PgPool;
use vauban_identity::application::{Holder, LocalAuthorisation, declare_repository_grants};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Resource};
use vauban_policy::application::port::WaiverSet;
use vauban_policy::infrastructure::postgres::PostgresWaivers;
use vauban_provenance::application::{RepositoryTrustError, take_over_trust};
use vauban_provenance::infrastructure::PostgresTrustPolicies;
use vauban_registry::application::port::{DeclarationTurns, Repositories, RepositoriesError};
use vauban_registry::application::{
    Retirements, declare_repositories, retire_undeclared_repositories,
};
use vauban_registry::domain::{Repository, RepositoryDeclaration, RepositoryName};
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::postgres::{PostgresDeclarationTurns, PostgresRepositories};

/// Applies the repository declaration in one turn: declares each repository, one reached below a
/// remote keeping whom that remote trusts, retires those it no longer names, and declares their grants. A declaration naming no repository applies nothing.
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
    let below = reached_below_a_remote(&repositories, declared).await?;
    take_over_trusts(pool, audit, &below).await?;
    declare_repositories(&repositories, &trail, declared).await?;
    if !below.is_empty() {
        PostgresWaivers::new(pool.clone()).renew().await?;
    }
    let retirements = retire_undeclared_repositories(&repositories, &trail, declared).await?;
    say_applied(declared, &retirements);
    let principals = PostgresPrincipals::new(pool.clone());
    for repository in declared {
        declare_grants(&repositories, &principals, &grants, repository).await?;
    }
    drop(turn);
    Ok(())
}

/// Those of `declared` kept below a remote, which this declaration makes repositories of their own.
async fn reached_below_a_remote(
    repositories: &PostgresRepositories,
    declared: &[RepositoryDeclaration],
) -> Result<Vec<Repository>, RepositoriesError> {
    let mut below = Vec::new();
    for declaration in declared {
        let kept = repositories.find(&declaration.name).await?;
        below.extend(kept.filter(|kept| kept.declared_by().is_some()));
    }
    Ok(below)
}

/// Has each of `below` trust whom the remote it was reached below does.
async fn take_over_trusts(
    pool: &PgPool,
    audit: &PostgresAudit,
    below: &[Repository],
) -> Result<(), RepositoryTrustError> {
    let policies = PostgresTrustPolicies::new(pool.clone());
    let authorisation = LocalAuthorisation::new(PostgresGrants::new(pool.clone()));
    for repository in below {
        take_over_trust(
            &policies,
            &authorisation,
            audit,
            repository.authority().as_uuid(),
            repository.id().as_uuid(),
            &repository.name().to_string(),
        )
        .await?;
    }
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

/// Makes a declared repository's grants what its declaration says, naming whom it skipped.
async fn declare_grants(
    repositories: &PostgresRepositories,
    principals: &PostgresPrincipals,
    grants: &PostgresGrants,
    declared: &RepositoryDeclaration,
) -> Result<(), Box<dyn std::error::Error>> {
    let repository = repositories
        .find(&declared.name)
        .await?
        .ok_or("a repository just declared is kept")?;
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
    let resource = Resource::repository(repository.id().as_uuid());
    let skipped = declare_repository_grants(principals, grants, resource, &holders).await?;
    for name in skipped {
        eprintln!(
            "vauban: `{}` grants to `{name}`, whom no principal is named; skipped",
            declared.name
        );
    }
    Ok(())
}
