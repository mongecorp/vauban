//! The local authorisation adapter against the shared case table.

use std::collections::HashMap;

use sqlx::PgPool;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::decision_cases::{CASES, CaseActor, CaseResource, GRANTS, REVOKED};
use vauban_identity_contract::{Action, Authorisation, Outcome, PrincipalId, Reach, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The table's roles, given principals and repositories of their own for this run.
struct Cast {
    actors: HashMap<CaseActor, PrincipalId>,
    resources: HashMap<CaseResource, Resource>,
}

impl Cast {
    fn new() -> Self {
        let fresh = || PrincipalId::from_uuid(uuid::Uuid::now_v7());
        let actors = [
            CaseActor::Developer,
            CaseActor::Pipeline,
            CaseActor::Lead,
            CaseActor::InstallAdministrator,
            CaseActor::Departed,
            CaseActor::Stranger,
        ]
        .into_iter()
        .map(|actor| (actor, fresh()))
        .chain([
            (CaseActor::Anonymous, PrincipalId::ANONYMOUS),
            (CaseActor::System, PrincipalId::SYSTEM),
        ])
        .collect::<HashMap<_, _>>();
        let repository = || Resource::repository(uuid::Uuid::now_v7());
        let resources = HashMap::from([
            (CaseResource::Staging, repository()),
            (CaseResource::Releases, repository()),
            (CaseResource::Public, repository()),
            (CaseResource::Install, Resource::install()),
            (
                CaseResource::DeveloperPrincipal,
                Resource::principal(actors[&CaseActor::Developer]),
            ),
        ]);
        Self { actors, resources }
    }

    fn grant(
        &self,
        (actor, action, resource): &(CaseActor, vauban_identity_contract::Action, CaseResource),
    ) -> Grant {
        Grant::new(self.actors[actor], *action, self.resources[resource])
            .expect("the table grants only what may be granted")
    }
}

#[tokio::test]
async fn the_local_adapter_reaches_every_decision_the_table_expects() {
    let grants = PostgresGrants::new(pool().await);
    let cast = Cast::new();
    for grant in GRANTS {
        grants.give(&cast.grant(grant)).await.unwrap();
    }
    for grant in REVOKED {
        grants.take_back(&cast.grant(grant)).await.unwrap();
    }
    let authorisation = LocalAuthorisation::new(grants);

    let mut wrong = Vec::new();
    for case in CASES {
        let decision = authorisation
            .check(
                cast.actors[&case.actor],
                case.action,
                cast.resources[&case.resource],
            )
            .await
            .unwrap();
        if decision.outcome() != case.expected {
            wrong.push(format!("{}: {:?}", case.name, decision.outcome()));
        }
    }

    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn the_local_adapter_reaches_every_decision_the_table_expects_asked_together() {
    let grants = PostgresGrants::new(pool().await);
    let cast = Cast::new();
    for grant in GRANTS {
        grants.give(&cast.grant(grant)).await.unwrap();
    }
    for grant in REVOKED {
        grants.take_back(&cast.grant(grant)).await.unwrap();
    }
    let authorisation = LocalAuthorisation::new(grants);

    let mut wrong = Vec::new();
    for case in CASES {
        let together: Vec<_> = CASES
            .iter()
            .filter(|other| (other.actor, other.action) == (case.actor, case.action))
            .collect();
        let resources: Vec<_> = together
            .iter()
            .map(|other| cast.resources[&other.resource])
            .collect();
        let decisions = authorisation
            .check_among(cast.actors[&case.actor], case.action, &resources)
            .await
            .unwrap();
        let at = together
            .iter()
            .position(|other| other.name == case.name)
            .expect("a case is among its own");
        if decisions[at].outcome() != case.expected {
            wrong.push(format!("{}: {:?}", case.name, decisions[at].outcome()));
        }
    }

    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn reach_names_every_repository_the_table_permits_by_grant_and_no_other() {
    let grants = PostgresGrants::new(pool().await);
    let cast = Cast::new();
    for grant in GRANTS {
        grants.give(&cast.grant(grant)).await.unwrap();
    }
    for grant in REVOKED {
        grants.take_back(&cast.grant(grant)).await.unwrap();
    }
    let authorisation = LocalAuthorisation::new(grants);

    let mut wrong = Vec::new();
    for case in CASES.iter().filter(|case| case.actor != CaseActor::System) {
        let Some(repository) = cast.resources[&case.resource].repository_id() else {
            continue;
        };
        let reached = authorisation
            .reached(cast.actors[&case.actor], case.action)
            .await
            .unwrap();
        if reached.contains(&repository) != (case.expected == Outcome::Permitted) {
            wrong.push(case.name);
        }
    }

    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn reach_leaves_out_what_the_system_may_do_by_rule() {
    let authorisation = LocalAuthorisation::new(PostgresGrants::new(pool().await));
    let repository = Resource::repository(uuid::Uuid::now_v7());

    let decision = authorisation
        .check(PrincipalId::SYSTEM, Action::Write, repository)
        .await
        .unwrap();
    let reached = authorisation
        .reached(PrincipalId::SYSTEM, Action::Write)
        .await
        .unwrap();

    assert_eq!(decision.outcome(), Outcome::Permitted);
    assert!(!reached.contains(&repository.repository_id().unwrap()));
}

#[tokio::test]
async fn the_operator_s_principal_administers_the_install_and_no_repository() {
    use vauban_identity::application::{
        Principals, appoint_install_administrator, bootstrap_principal,
    };
    use vauban_identity::domain::Password;
    use vauban_identity::infrastructure::passwords::Argon2Passwords;
    use vauban_identity::infrastructure::postgres::PostgresPrincipals;
    use vauban_identity_contract::{Action, Outcome};

    let pool = pool().await;
    let principals = PostgresPrincipals::new(pool.clone());
    let grants = PostgresGrants::new(pool);
    let name = format!("operator-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    bootstrap_principal(
        &principals,
        &Argon2Passwords::new(1),
        &name,
        &Password::new("a long operator password".to_owned()),
    )
    .await
    .unwrap();

    appoint_install_administrator(&principals, &grants, &name)
        .await
        .unwrap();

    let operator = principals
        .credential(&name)
        .await
        .unwrap()
        .unwrap()
        .principal;
    let authorisation = LocalAuthorisation::new(grants);
    let install = authorisation
        .check(operator, Action::Administer, Resource::install())
        .await
        .unwrap();
    let repository = authorisation
        .check(
            operator,
            Action::Read,
            Resource::repository(uuid::Uuid::now_v7()),
        )
        .await
        .unwrap();
    assert_eq!(
        (install.outcome(), repository.outcome()),
        (Outcome::Permitted, Outcome::Denied)
    );
}

#[tokio::test]
async fn the_install_administrator_appointed_at_start_may_set_the_install_s_policy() {
    use vauban_identity::application::{
        Principals, appoint_install_administrator, bootstrap_principal,
    };
    use vauban_identity::domain::Password;
    use vauban_identity::infrastructure::passwords::Argon2Passwords;
    use vauban_identity::infrastructure::postgres::PostgresPrincipals;

    let pool = pool().await;
    let principals = PostgresPrincipals::new(pool.clone());
    let grants = PostgresGrants::new(pool);
    let name = format!("operator-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    bootstrap_principal(
        &principals,
        &Argon2Passwords::new(1),
        &name,
        &Password::new("a long operator password".to_owned()),
    )
    .await
    .unwrap();

    appoint_install_administrator(&principals, &grants, &name)
        .await
        .unwrap();

    let operator = principals
        .credential(&name)
        .await
        .unwrap()
        .unwrap()
        .principal;
    let decision = LocalAuthorisation::new(grants)
        .check(operator, Action::SetPolicy, Resource::install())
        .await
        .unwrap();
    assert_eq!(decision.outcome(), Outcome::Permitted);
}

#[tokio::test]
async fn a_person_signing_in_through_the_identity_provider_alone_is_appointed_the_install_s_administrator()
 {
    use vauban_identity::application::{
        ProviderCreation, ProviderPrincipals, appoint_install_administrator,
    };
    use vauban_identity::domain::ExternalIdentity;
    use vauban_identity::infrastructure::postgres::{
        PostgresPrincipals, PostgresProviderPrincipals,
    };
    use vauban_identity_contract::{Action, Outcome};

    let pool = pool().await;
    let grants = PostgresGrants::new(pool.clone());
    let name = format!("operator-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    let identity = ExternalIdentity {
        issuer: "https://idp.example".to_owned(),
        subject: uuid::Uuid::now_v7().to_string(),
    };
    let ProviderCreation::Created(arrival) = PostgresProviderPrincipals::new(pool.clone())
        .create(&identity, &name)
        .await
        .unwrap()
    else {
        panic!("the name is free");
    };

    appoint_install_administrator(&PostgresPrincipals::new(pool), &grants, &name)
        .await
        .unwrap();

    let decision = LocalAuthorisation::new(grants)
        .check(arrival.principal, Action::Administer, Resource::install())
        .await
        .unwrap();
    assert_eq!(decision.outcome(), Outcome::Permitted);
}

#[tokio::test]
async fn appointing_a_name_nobody_holds_the_install_s_administrator_says_nobody_holds_it() {
    use vauban_identity::application::appoint_install_administrator;
    use vauban_identity::infrastructure::postgres::PostgresPrincipals;

    let pool = pool().await;
    let name = format!("nobody-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();

    let appointed = appoint_install_administrator(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool),
        &name,
    )
    .await;

    assert_eq!(
        appointed.map_err(|error| error.to_string()),
        Err(format!(
            "the identity store failed: no principal is named `{name}`"
        ))
    );
}

#[tokio::test]
async fn a_name_the_declaration_made_a_service_account_s_is_never_the_install_s_administrator_s() {
    use vauban_identity::application::{DeclaredServiceAccounts, appoint_install_administrator};
    use vauban_identity::infrastructure::postgres::{
        PostgresDeclaredServiceAccounts, PostgresPrincipals,
    };
    let pool = pool().await;
    let accounts = PostgresDeclaredServiceAccounts::new(pool.clone());
    let name = format!("declared-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    accounts.declare(&name).await.unwrap();
    sqlx::query("UPDATE principal SET state = 'ended' WHERE name = $1")
        .bind(name.to_string())
        .execute(&pool)
        .await
        .unwrap();

    let appointed = appoint_install_administrator(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool),
        &name,
    )
    .await;

    assert_eq!(
        appointed.map_err(|error| error.to_string()),
        Err(format!(
            "the identity store failed: `{name}` is a service account, and the install's administrator is a person"
        ))
    );
}

#[tokio::test]
async fn a_service_account_is_refused_as_the_install_s_administrator_saying_it_is_no_person() {
    use vauban_identity::application::{Principals, appoint_install_administrator};
    use vauban_identity::infrastructure::postgres::PostgresPrincipals;

    let pool = pool().await;
    let principals = PostgresPrincipals::new(pool.clone());
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    principals.create_service(&name).await.unwrap();

    let appointed =
        appoint_install_administrator(&principals, &PostgresGrants::new(pool), &name).await;

    assert_eq!(
        appointed.map_err(|error| error.to_string()),
        Err(format!(
            "the identity store failed: `{name}` is a service account, and the install's administrator is a person"
        ))
    );
}

/// A service account newly created, holding each of `held` by a grant of its own.
async fn service_account_holding(pool: &PgPool, held: &[(Action, Resource)]) -> PrincipalId {
    use vauban_identity::application::Principals;
    use vauban_identity::infrastructure::postgres::PostgresPrincipals;

    let principals = PostgresPrincipals::new(pool.clone());
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple())
        .parse()
        .unwrap();
    principals.create_service(&name).await.unwrap();
    let account = principals.service_named(&name).await.unwrap().unwrap();
    let grants = PostgresGrants::new(pool.clone());
    for (action, resource) in held {
        grants
            .give(&Grant::new(account, *action, *resource).unwrap())
            .await
            .unwrap();
    }
    account
}

#[tokio::test]
async fn a_service_account_never_administers_the_install_whatever_it_holds() {
    let pool = pool().await;
    let held = [(Action::Administer, Resource::install())];
    let account = service_account_holding(&pool, &held).await;

    let decision = LocalAuthorisation::new(PostgresGrants::new(pool))
        .check(account, Action::Administer, Resource::install())
        .await
        .unwrap();

    assert_eq!(decision.outcome(), Outcome::Denied);
}

#[tokio::test]
async fn a_service_account_never_sets_the_install_s_policy_whatever_it_holds() {
    let pool = pool().await;
    let held = [(Action::SetPolicy, Resource::install())];
    let account = service_account_holding(&pool, &held).await;

    let decision = LocalAuthorisation::new(PostgresGrants::new(pool))
        .check(account, Action::SetPolicy, Resource::install())
        .await
        .unwrap();

    assert_eq!(decision.outcome(), Outcome::Denied);
}

#[tokio::test]
async fn a_service_account_still_reads_and_sets_the_policy_of_a_repository_granted_it() {
    let pool = pool().await;
    let repository = Resource::repository(uuid::Uuid::now_v7());
    let held = [(Action::Read, repository), (Action::SetPolicy, repository)];
    let account = service_account_holding(&pool, &held).await;
    let authorisation = LocalAuthorisation::new(PostgresGrants::new(pool));

    let read = authorisation
        .check(account, Action::Read, repository)
        .await
        .unwrap();
    let set = authorisation
        .check(account, Action::SetPolicy, repository)
        .await
        .unwrap();

    assert_eq!(
        (read.outcome(), set.outcome()),
        (Outcome::Permitted, Outcome::Permitted)
    );
}

#[tokio::test]
async fn a_service_account_asked_about_the_install_and_a_repository_at_once_sets_only_the_repository_s_policy()
 {
    let pool = pool().await;
    let repository = Resource::repository(uuid::Uuid::now_v7());
    let held = [
        (Action::SetPolicy, Resource::install()),
        (Action::SetPolicy, repository),
    ];
    let account = service_account_holding(&pool, &held).await;

    let decisions = LocalAuthorisation::new(PostgresGrants::new(pool))
        .check_among(
            account,
            Action::SetPolicy,
            &[Resource::install(), repository],
        )
        .await
        .unwrap();

    let outcomes: Vec<Outcome> = decisions
        .iter()
        .map(|decision| decision.outcome())
        .collect();
    assert_eq!(outcomes, [Outcome::Denied, Outcome::Permitted]);
}

#[tokio::test]
async fn administering_the_install_does_not_by_itself_allow_setting_its_policy() {
    let grants = PostgresGrants::new(pool().await);
    let administrator = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    grants
        .give(&Grant::new(administrator, Action::Administer, Resource::install()).unwrap())
        .await
        .unwrap();

    let decision = LocalAuthorisation::new(grants)
        .check(administrator, Action::SetPolicy, Resource::install())
        .await
        .unwrap();
    assert_eq!(decision.outcome(), Outcome::Denied);
}
