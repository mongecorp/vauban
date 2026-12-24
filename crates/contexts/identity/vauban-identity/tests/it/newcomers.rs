//! Whoever comes to exist holds what the declaration last applied names them for, without it being
//! applied again.

use std::time::Duration;

use sqlx::PgPool;
use vauban_identity::application::{
    Arrival, Filing, Holder, Invitations, LocalAuthorisation, Principals, ProviderCreation,
    ProviderPrincipals, SignUps, declare_repository_grants,
};
use vauban_identity::domain::{ExternalIdentity, InvitationSecret, PasswordHash, PrincipalName};
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPrincipals, PostgresProviderPrincipals,
    PostgresSignUps,
};
use vauban_identity_contract::{Action, Authorisation, Outcome, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

struct Install {
    pool: PgPool,
    grants: PostgresGrants,
    principals: PostgresPrincipals,
}

impl Install {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        Self {
            grants: PostgresGrants::new(pool.clone()),
            principals: PostgresPrincipals::new(pool.clone()),
            pool,
        }
    }

    /// Declares that `name` alone may write to `repository`.
    async fn declares(&self, repository: Resource, name: &PrincipalName) {
        let writes = (Action::Write, Holder::Named(name.to_string()));
        self.applies(repository, &[writes]).await;
    }

    async fn applies(&self, repository: Resource, declared: &[(Action, Holder)]) {
        declare_repository_grants(&self.grants, repository, declared)
            .await
            .expect("the grants are declared");
    }

    async fn may_write(&self, principal: PrincipalId, repository: Resource) -> bool {
        LocalAuthorisation::new(self.grants.clone())
            .check(principal, Action::Write, repository)
            .await
            .expect("the grants are readable")
            .outcome()
            == Outcome::Permitted
    }

    async fn joins(&self, name: &PrincipalName) -> PrincipalId {
        let is_created = self.principals.create(name, &password()).await;
        assert!(is_created.expect("the principal is kept"));
        self.id_of(name).await
    }

    async fn id_of(&self, name: &PrincipalName) -> PrincipalId {
        let held = self.principals.named(name).await;
        held.expect("the principals are readable")
            .expect("the name is held")
    }

    async fn invites(&self, name: &PrincipalName) -> InvitationSecret {
        let inviter = self.joins(&newcomer()).await;
        let secret = InvitationSecret::generate();
        let issued = PostgresInvitations::new(self.pool.clone())
            .issue(name, inviter, &secret.hash(), WEEK)
            .await;
        assert!(issued.expect("the invitation is kept").is_some());
        secret
    }

    async fn accepts(&self, invitation: &InvitationSecret) {
        let accepted = PostgresInvitations::new(self.pool.clone())
            .accept(&invitation.hash(), &password())
            .await;
        assert!(accepted.expect("the invitation is accepted").is_some());
    }
}

/// Declares that `name`, whom nobody holds yet, may write to a repository.
pub async fn declares_a_grant_to(pool: &PgPool, name: &str) {
    let writes = (Action::Write, Holder::Named(name.to_owned()));
    let grants = PostgresGrants::new(pool.clone());
    let unheld = declare_repository_grants(&grants, repository(), &[writes]).await;
    assert_eq!(unheld.expect("the grant is declared"), [name]);
}

fn newcomer() -> PrincipalName {
    let name = format!("newcomer-{}", uuid::Uuid::now_v7().simple());
    name.parse().expect("a principal name")
}

fn repository() -> Resource {
    Resource::repository(uuid::Uuid::now_v7())
}

fn password() -> PasswordHash {
    PasswordHash::new("$argon2id$nobody-signs-in-with-it".to_owned())
}

#[tokio::test]
async fn somebody_who_accepts_an_invitation_holds_what_was_declared_before_they_were_invited() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    let invitation = install.invites(&name).await;

    install.accepts(&invitation).await;

    let id = install.id_of(&name).await;
    assert!(install.may_write(id, team).await);
}

#[tokio::test]
async fn somebody_invited_again_once_their_invitation_was_withdrawn_holds_what_is_declared() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.invites(&name).await;
    install.declares(team, &name).await;
    let withdrawn = PostgresInvitations::new(install.pool.clone())
        .withdraw(&name)
        .await;
    assert!(withdrawn.expect("the invitation is withdrawn").is_some());
    let invitation = install.invites(&name).await;

    install.accepts(&invitation).await;

    let id = install.id_of(&name).await;
    assert!(install.may_write(id, team).await);
}

#[tokio::test]
async fn somebody_who_asks_to_sign_up_holds_what_is_declared_once_approved_and_not_before() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    let sign_ups = PostgresSignUps::new(install.pool.clone());
    let filed = sign_ups.file(&name, &password(), u32::MAX).await;
    let Ok(Filing::Filed(id)) = filed else {
        panic!("the request is filed: {filed:?}");
    };
    let while_waiting = install.may_write(id, team).await;

    let approved = sign_ups.approve(&name).await;

    let received = Arrival {
        principal: id,
        has_received_grants: true,
    };
    assert_eq!(approved.expect("the request is approved"), Some(received));
    assert_eq!(
        (while_waiting, install.may_write(id, team).await),
        (false, true)
    );
}

#[tokio::test]
async fn somebody_first_signing_in_through_the_provider_holds_what_is_declared() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    let identity = ExternalIdentity {
        issuer: "https://provider.example".to_owned(),
        subject: name.to_string(),
    };

    let created = PostgresProviderPrincipals::new(install.pool.clone())
        .create(&identity, &name)
        .await;

    let Ok(ProviderCreation::Created(arrival)) = created else {
        panic!("the principal is created: {created:?}");
    };
    assert!(install.may_write(arrival.principal, team).await);
}

#[tokio::test]
async fn a_service_account_created_after_the_declaration_holds_what_it_grants() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;

    let created = install.principals.create_service(&name).await;

    assert!(created.expect("the service account is kept").is_some());
    let id = install.id_of(&name).await;
    assert!(install.may_write(id, team).await);
}

#[tokio::test]
async fn an_operator_created_with_a_password_holds_what_is_declared() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;

    let id = install.joins(&name).await;

    assert!(install.may_write(id, team).await);
}

#[tokio::test]
async fn a_newcomer_the_declaration_no_longer_names_receives_nothing() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    install.applies(team, &[]).await;

    let id = install.joins(&name).await;

    assert!(!install.may_write(id, team).await);
}

#[tokio::test]
async fn a_newcomer_whose_name_is_declared_in_another_case_receives_nothing() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    let capitalised = Holder::Named(name.to_string().to_uppercase());
    install.applies(team, &[(Action::Write, capitalised)]).await;

    let id = install.joins(&name).await;

    assert!(!install.may_write(id, team).await);
}

#[tokio::test]
async fn applying_the_same_declaration_twice_gives_a_newcomer_the_same() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    install.declares(team, &name).await;

    let id = install.joins(&name).await;

    assert!(install.may_write(id, team).await);
}

#[tokio::test]
async fn what_a_newcomer_received_is_taken_back_once_no_longer_declared() {
    let install = Install::new().await;
    let (name, team) = (newcomer(), repository());
    install.declares(team, &name).await;
    let id = install.joins(&name).await;

    install.applies(team, &[]).await;

    assert!(!install.may_write(id, team).await);
}

#[tokio::test]
async fn everybody_joining_while_the_declaration_is_applied_holds_what_it_grants() {
    let install = Install::new().await;
    let mut without = Vec::new();
    for _ in 0..100 {
        let (name, team) = (newcomer(), repository());

        let (id, ()) = tokio::join!(install.joins(&name), install.declares(team, &name));

        if !install.may_write(id, team).await {
            without.push(name.to_string());
        }
    }
    assert_eq!(without, Vec::<String>::new());
}
