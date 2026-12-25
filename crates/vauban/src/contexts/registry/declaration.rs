//! The repository declaration, applied by `serve` at start and by `maintain --apply-declaration`.

use std::fmt::Display;
use std::path::Path;

use sqlx::PgPool;
use vauban_identity::application::{
    Grants, Holder, InstallGrantChanges, LocalAuthorisation, ServiceAccountsApplied,
    declare_install_grants, declare_repository_grants, declare_service_accounts, declared_access,
    expanded, refuse_names_people_hold, service_accounts_among, undeclared_groups,
};
use vauban_identity::domain::AccessDeclaration;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::postgres::{
    PostgresDeclaredServiceAccounts, PostgresGrants, PostgresPrincipals,
};
use vauban_identity_contract::{Action, Resource};
use vauban_policy::application::port::WaiverSet;
use vauban_policy::infrastructure::postgres::PostgresWaivers;
use vauban_provenance::application::take_over_trust;
use vauban_provenance::infrastructure::PostgresTrustPolicies;
use vauban_registry::application::port::{DeclarationTurns, Repositories, RepositoriesError};
use vauban_registry::application::{
    Retirements, declare_repositories, remote_above, retire_undeclared_repositories,
    unenforced_below_a_remote,
};
use vauban_registry::domain::{DeclaredKind, RepositoryDeclaration, RepositoryName};
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::postgres::{PostgresDeclarationTurns, PostgresRepositories};

use super::declared_tokens::{mounted_secrets, take_tokens};

/// The access declaration in `file`, if one is named; none gives no right beyond the repositories'
/// own lines.
pub fn access_in(file: Option<&Path>) -> Result<AccessDeclaration, Box<dyn std::error::Error>> {
    let Some(file) = file else {
        return Ok(AccessDeclaration::default());
    };
    let text = std::fs::read_to_string(file).map_err(|error| {
        format!(
            "the access declaration `{}` cannot be read: {error}; nothing applied",
            file.display()
        )
    })?;
    Ok(declared_access(&text).map_err(|error| format!("{error}; nothing applied"))?)
}

/// Applies the repository declaration in one turn: declares each repository, one reached below a
/// remote keeping whom that remote trusts, retires those it no longer names, declares their
/// grants, from their lines and from `access`, and the install's grants `access` gives. A
/// declaration naming no repository applies nothing, and neither does one `access` does not match.
/// Last, has service accounts take their tokens from the Secrets mounted in `secrets`, and answers a
/// sentence for each that took none.
pub async fn apply_repository_declaration(
    pool: &PgPool,
    audit: &PostgresAudit,
    declared: &[RepositoryDeclaration],
    access: &AccessDeclaration,
    secrets: Option<&Path>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if declared.is_empty() {
        eprintln!(
            "vauban: the repository declaration names no repository; nothing applied, the access \
             declaration included"
        );
        return Ok(Vec::new());
    }
    matched(declared, access)?;
    let repositories = PostgresRepositories::new(pool.clone());
    let grants = PostgresGrants::new(pool.clone());
    let trail = AuditedTrail::new(
        CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
        audit.clone(),
    );
    let accounts = PostgresDeclaredServiceAccounts::new(pool.clone());
    let turn = PostgresDeclarationTurns::new(pool.clone())
        .exclusive()
        .await?;
    refuse_names_people_hold(&accounts, access.service_accounts().unwrap_or_default()).await?;
    let install_holders = install_holders(access);
    refuse_service_accounts(pool, access, &install_holders).await?;
    let secrets = mounted_secrets(access, secrets)?;
    let below = reached_below_a_remote(&repositories, declared).await?;
    let new = not_kept_yet(&repositories, declared).await?;
    take_over_trusts(pool, audit, &repositories, &below).await?;
    declare_repositories(&repositories, &trail, declared).await?;
    let fetched_alike = fetched_as_by_the_remote_above(&repositories, declared, &new).await?;
    take_over_trusts(pool, audit, &repositories, &fetched_alike).await?;
    if !below.is_empty() {
        PostgresWaivers::new(pool.clone()).renew().await?;
    }
    let retirements = retire_undeclared_repositories(&repositories, &trail, declared).await?;
    say_applied(declared, &retirements);
    say_unenforced(&unenforced_below_a_remote(&repositories, declared).await?);
    let mut ids = Vec::with_capacity(declared.len());
    for repository in declared {
        ids.push(kept_id(&repositories, &repository.name).await?);
    }
    if let Some(listed) = access.service_accounts() {
        let authorisation = LocalAuthorisation::new(grants.clone());
        say_accounts_applied(
            &declare_service_accounts(&accounts, &authorisation, audit, listed).await?,
        );
    }
    grants.forget_awaited_beyond(&ids).await?;
    for (repository, id) in declared.iter().zip(ids) {
        declare_grants(&grants, Resource::repository(id), repository, access).await?;
    }
    let authorisation = LocalAuthorisation::new(grants.clone());
    let changes = declare_install_grants(&grants, &authorisation, audit, &install_holders).await?;
    say_install_applied(access, &changes);
    let not_taken = take_tokens(pool, audit, access, &secrets).await?;
    drop(turn);
    Ok(not_taken)
}

/// Those of `declared` kept below a remote, which this declaration makes repositories of their
/// own, each with that remote.
async fn reached_below_a_remote(
    repositories: &PostgresRepositories,
    declared: &[RepositoryDeclaration],
) -> Result<Vec<(RepositoryName, uuid::Uuid)>, RepositoriesError> {
    let mut below = Vec::new();
    for declaration in declared {
        let kept = repositories.find(&declaration.name).await?;
        let remote = kept.and_then(|kept| kept.declared_by());
        below.extend(remote.map(|remote| (declaration.name.clone(), remote.as_uuid())));
    }
    Ok(below)
}

/// Those of `declared` not kept yet, each after the ones it is below.
async fn not_kept_yet<'a>(
    repositories: &PostgresRepositories,
    declared: &'a [RepositoryDeclaration],
) -> Result<Vec<&'a RepositoryDeclaration>, RepositoriesError> {
    let mut new = Vec::new();
    for declaration in declared {
        if repositories.find(&declaration.name).await?.is_none() {
            new.push(declaration);
        }
    }
    new.sort_by_key(|declaration| declaration.name.to_string());
    Ok(new)
}

/// Those of `new` that fetch what the remote above them would, each with that remote.
async fn fetched_as_by_the_remote_above(
    repositories: &PostgresRepositories,
    declared: &[RepositoryDeclaration],
    new: &[&RepositoryDeclaration],
) -> Result<Vec<(RepositoryName, uuid::Uuid)>, Box<dyn std::error::Error>> {
    let mut fetched_alike = Vec::new();
    for declaration in new {
        let above = remote_above(repositories, declared, &declaration.name).await?;
        if let Some((remote, upstream)) = above
            && declaration.kind == DeclaredKind::Remote(upstream)
        {
            let remote = kept_id(repositories, &remote.name).await?;
            fetched_alike.push((declaration.name.clone(), remote));
        }
    }
    Ok(fetched_alike)
}

/// Has each repository named in `below` trust whom the remote it comes with does.
async fn take_over_trusts(
    pool: &PgPool,
    audit: &PostgresAudit,
    repositories: &PostgresRepositories,
    below: &[(RepositoryName, uuid::Uuid)],
) -> Result<(), Box<dyn std::error::Error>> {
    let policies = PostgresTrustPolicies::new(pool.clone());
    let authorisation = LocalAuthorisation::new(PostgresGrants::new(pool.clone()));
    for (name, remote) in below {
        take_over_trust(
            &policies,
            &authorisation,
            audit,
            *remote,
            kept_id(repositories, name).await?,
            &name.to_string(),
        )
        .await?;
    }
    Ok(())
}

/// Whether `access` gives rights only on repositories declared, and none on a repository whose
/// line gives some.
fn matched(
    declared: &[RepositoryDeclaration],
    access: &AccessDeclaration,
) -> Result<(), Box<dyn std::error::Error>> {
    let names: Vec<String> = declared
        .iter()
        .map(|repository| repository.name.to_string())
        .collect();
    if let Some(undeclared) = access
        .repositories()
        .find(|name| !names.iter().any(|declared| declared == name))
    {
        return Err(format!(
            "the access declaration gives rights on `{undeclared}`, which no repository \
             declaration names; nothing applied"
        )
        .into());
    }
    if let Some(twice) = declared.iter().find(|repository| {
        !repository.grants.is_empty() && !access.rights_on(&repository.name.to_string()).is_empty()
    }) {
        return Err(format!(
            "`{}` is given rights on its line and in the access declaration; nothing applied",
            twice.name
        )
        .into());
    }
    let named: Vec<Holder> = declared
        .iter()
        .flat_map(|repository| {
            let rights = access.rights_on(&repository.name.to_string()).to_vec();
            repository
                .grants
                .iter()
                .cloned()
                .chain(rights)
                .collect::<Vec<_>>()
        })
        .chain(access.install_rights().to_vec())
        .flat_map(|(_, names)| names.into_iter().map(Holder::Named))
        .collect();
    let undeclared = undeclared_groups(access, &named);
    if !undeclared.is_empty() {
        return Err(format!(
            "the declaration grants to {}, which the access declaration does not declare; \
             nothing applied",
            undeclared
                .iter()
                .map(|group| format!("`{group}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    }
    Ok(())
}

/// Who `access` gives each right on the install to, each group named standing for its members.
fn install_holders(access: &AccessDeclaration) -> Vec<(Action, String)> {
    let named: Vec<(Action, Holder)> = access
        .install_rights()
        .iter()
        .flat_map(|(action, names)| {
            names
                .iter()
                .map(|name| (*action, Holder::Named(name.clone())))
        })
        .collect();
    expanded(access, &named)
        .into_iter()
        .filter_map(|(action, holder)| match holder {
            Holder::Named(name) => Some((action, name)),
            Holder::Anyone => None,
        })
        .collect()
}

/// Refuses the declaration when it gives a right on the install to a service account, kept or
/// declared beside it, the install's rights being for people only.
async fn refuse_service_accounts(
    pool: &PgPool,
    access: &AccessDeclaration,
    holders: &[(Action, String)],
) -> Result<(), Box<dyn std::error::Error>> {
    let names: Vec<String> = holders.iter().map(|(_, name)| name.clone()).collect();
    let mut services =
        service_accounts_among(&PostgresPrincipals::new(pool.clone()), &names).await?;
    let declared = access.service_accounts().unwrap_or_default();
    for name in names {
        let is_declared = declared.iter().any(|account| account.to_string() == name);
        if is_declared && !services.contains(&name) {
            services.push(name);
        }
    }
    if services.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the access declaration gives a right on the install to {}, a service account, and only a \
         person holds one; nothing applied",
        services
            .iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ")
    )
    .into())
}

fn say_install_applied(access: &AccessDeclaration, changes: &InstallGrantChanges) {
    for change in &changes.given {
        println!(
            "vauban: gave `{}` the right to {}",
            change.name,
            change.right()
        );
    }
    for change in &changes.taken_back {
        println!(
            "vauban: took back from `{}` the right to {}",
            change.name,
            change.right()
        );
    }
    for name in &changes.unheld {
        let through: String = groups_naming(access, name)
            .iter()
            .map(|group| format!(" through `{group}`"))
            .collect();
        eprintln!(
            "vauban: the install is granted to `{name}`{through}, a name no person with an active \
             account holds; skipped: apply the declaration again once their account is active"
        );
    }
}

/// The groups `access` gives a right on the install to that hold `name`, each once, in order.
fn groups_naming(access: &AccessDeclaration, name: &str) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    for (_, holders) in access.install_rights() {
        for holder in holders {
            let is_a_group_holding_it = holder.starts_with('@')
                && access.groups().expanded(holder).contains(&name)
                && !groups.contains(holder);
            if is_a_group_holding_it {
                groups.push(holder.clone());
            }
        }
    }
    groups
}

fn say_unenforced(unenforced: &[(RepositoryName, RepositoryName)]) {
    for (path, remote) in unenforced {
        eprintln!(
            "vauban: `{path}` doesn't enforce policy, though `{remote}`, which it is below, does; \
             its line doesn't say `enforce`"
        );
    }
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

fn say_accounts_applied(applied: &ServiceAccountsApplied) {
    if !applied.declared.is_empty() {
        println!(
            "vauban: declared the service accounts {}",
            listed(&applied.declared)
        );
    }
    if !applied.ended.is_empty() {
        println!(
            "vauban: took the service accounts {} out of use, which the access declaration no \
             longer lists",
            listed(&applied.ended)
        );
    }
}

fn listed<'a, N: Display + 'a>(names: impl IntoIterator<Item = &'a N>) -> String {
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
    repository: Resource,
    declared: &RepositoryDeclaration,
    access: &AccessDeclaration,
) -> Result<(), Box<dyn std::error::Error>> {
    let rights = access.rights_on(&declared.name.to_string());
    let mut holders: Vec<(Action, Holder)> = declared
        .grants
        .iter()
        .chain(rights)
        .flat_map(|(action, names)| {
            names
                .iter()
                .map(|name| (*action, Holder::Named(name.clone())))
        })
        .collect();
    if declared.is_anonymous_readable {
        holders.push((Action::Read, Holder::Anyone));
    }
    let holders = expanded(access, &holders);
    let unheld = declare_repository_grants(grants, repository, &holders).await?;
    for name in unheld {
        eprintln!(
            "vauban: `{}` grants to `{name}`, a name nobody holds yet; given once somebody does",
            declared.name
        );
    }
    Ok(())
}
