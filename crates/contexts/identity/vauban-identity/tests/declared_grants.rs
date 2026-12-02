//! A repository's grants, as configuration declares them: given at startup, and taken back once
//! no longer declared (SAD VADR-029).

use sqlx::PgPool;
use vauban_identity::application::{
    Holder, LocalAuthorisation, Principals, bootstrap_principal, declare_repository_grants,
};
use vauban_identity::domain::Password;
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Authorisation, Outcome, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Install {
    principals: PostgresPrincipals,
    grants: PostgresGrants,
}

async fn install() -> Install {
    let pool = pool().await;
    Install {
        principals: PostgresPrincipals::new(pool.clone()),
        grants: PostgresGrants::new(pool),
    }
}

impl Install {
    async fn person(&self) -> (String, PrincipalId) {
        let name = format!("dev-{}", uuid::Uuid::now_v7().simple());
        bootstrap_principal(
            &self.principals,
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new("a long enough password".to_owned()),
        )
        .await
        .unwrap();
        let id = self
            .principals
            .named(&name.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        (name, id)
    }

    async fn declare(&self, repository: Resource, declared: &[(Action, Holder)]) -> Vec<String> {
        declare_repository_grants(&self.principals, &self.grants, repository, declared)
            .await
            .unwrap()
    }

    async fn may(&self, who: PrincipalId, action: Action, repository: Resource) -> bool {
        let decision = LocalAuthorisation::new(self.grants.clone())
            .check(who, action, repository)
            .await
            .unwrap();
        decision.outcome() == Outcome::Permitted
    }
}

fn repository() -> Resource {
    Resource::repository(uuid::Uuid::now_v7())
}

#[tokio::test]
async fn a_declared_grant_is_given() {
    let install = install().await;
    let (name, id) = install.person().await;
    let team = repository();

    install
        .declare(team, &[(Action::Write, Holder::Named(name))])
        .await;

    assert!(install.may(id, Action::Write, team).await);
}

#[tokio::test]
async fn a_grant_no_longer_declared_is_taken_back() {
    let install = install().await;
    let (name, id) = install.person().await;
    let team = repository();
    install
        .declare(team, &[(Action::Write, Holder::Named(name))])
        .await;

    install.declare(team, &[]).await;

    assert!(!install.may(id, Action::Write, team).await);
}

#[tokio::test]
async fn anyone_reads_while_anonymous_read_is_declared_and_not_after() {
    let install = install().await;
    let team = repository();
    install
        .declare(team, &[(Action::Read, Holder::Anyone)])
        .await;
    let while_declared = install
        .may(PrincipalId::ANONYMOUS, Action::Read, team)
        .await;

    install.declare(team, &[]).await;

    assert!(while_declared);
    assert!(
        !install
            .may(PrincipalId::ANONYMOUS, Action::Read, team)
            .await
    );
}

#[tokio::test]
async fn declaring_one_repository_leaves_every_other_alone() {
    let install = install().await;
    let (name, id) = install.person().await;
    let (team, other) = (repository(), repository());
    install
        .declare(other, &[(Action::Read, Holder::Named(name))])
        .await;

    install.declare(team, &[]).await;

    assert!(install.may(id, Action::Read, other).await);
}

#[tokio::test]
async fn a_name_nobody_holds_is_skipped_and_reported() {
    let install = install().await;
    let team = repository();
    let nobody = format!("nobody-{}", uuid::Uuid::now_v7().simple());

    let unknown = install
        .declare(team, &[(Action::Write, Holder::Named(nobody.clone()))])
        .await;

    assert_eq!(unknown, [nobody]);
}
