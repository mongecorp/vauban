use core::net::IpAddr;
use std::future::Future;
use std::time::Duration;

use crate::{Action, PrincipalId, Resource};

/// Who a request acts as, and how far the credential it carried reaches: the principal's grants
/// decide what it may do, and the credential's scope can only narrow that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    principal: PrincipalId,
    scope: Option<Vec<(Resource, Action)>>,
    token: Option<uuid::Uuid>,
}

impl Caller {
    /// A request carrying no credential.
    pub fn anonymous() -> Self {
        Self::unscoped(PrincipalId::ANONYMOUS)
    }

    /// Acting as `principal`, reaching everything it may do.
    pub fn unscoped(principal: PrincipalId) -> Self {
        Self {
            principal,
            scope: None,
            token: None,
        }
    }

    /// Acting as `principal`, reaching no further than `scope`.
    pub fn scoped(principal: PrincipalId, scope: Vec<(Resource, Action)>) -> Self {
        Self {
            principal,
            scope: Some(scope),
            token: None,
        }
    }

    /// The same caller, acting by way of the Vauban token `token`.
    pub fn through(self, token: uuid::Uuid) -> Self {
        Self {
            token: Some(token),
            ..self
        }
    }

    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The Vauban token the request presented; none for a session or no credential.
    pub fn token(&self) -> Option<uuid::Uuid> {
        self.token
    }

    /// Whether the credential reaches `action` on `resource`; grants still decide.
    pub fn reaches(&self, action: Action, resource: Resource) -> bool {
        self.scope
            .as_ref()
            .is_none_or(|scope| scope.contains(&(resource, action)))
    }
}

/// *Who is this?*, from what a registry request presented.
pub trait Identity: Send + Sync {
    /// The caller a bearer token names; none when it names nobody any more.
    fn resolve(
        &self,
        bearer: &str,
    ) -> impl Future<Output = Result<Option<Caller>, IdentityError>> + Send;
}

/// What a name and a Vauban token sent as Basic credentials come to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasicSignIn {
    Caller(Caller),
    /// Alike for an unknown name, a token its owner is not named so, an account's password and a
    /// token revoked or expired.
    Refused,
    /// Too many refusals for the name or the client; asked again after the wait.
    Throttled(Duration),
}

/// *Who is this?*, from a name and a Vauban token a registry client sends as Basic credentials
/// after a challenge.
pub trait BasicCredentials: Send + Sync {
    /// Only a token, never a password, signs in, within its own expiry, revocation and scope;
    /// refusals are counted per name and per client `address`.
    fn sign_in(
        &self,
        name: &str,
        token: &str,
        address: IpAddr,
    ) -> impl Future<Output = Result<BasicSignIn, IdentityError>> + Send;
}

/// *Who is this?*, from the cookies a browser sent with a request to `/api`.
pub trait Sessions: Send + Sync {
    /// The caller a live session names; none without one. Using a session keeps it alive exactly
    /// as identity's own routes do.
    fn caller(
        &self,
        cookie_header: &str,
    ) -> impl Future<Output = Result<Option<Caller>, IdentityError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn someone() -> PrincipalId {
        PrincipalId::from_uuid(uuid::Uuid::now_v7())
    }

    fn repository() -> Resource {
        Resource::repository(uuid::Uuid::now_v7())
    }

    #[test]
    fn an_unscoped_caller_reaches_whatever_its_grants_allow() {
        let caller = Caller::unscoped(someone());
        assert!(caller.reaches(Action::Promote, repository()));
    }

    #[test]
    fn a_scoped_caller_reaches_only_the_pairs_named() {
        let (team, other) = (repository(), repository());
        let caller = Caller::scoped(someone(), vec![(team, Action::Read)]);
        assert!(caller.reaches(Action::Read, team));
        assert!(!caller.reaches(Action::Write, team));
        assert!(!caller.reaches(Action::Read, other));
    }

    #[test]
    fn the_anonymous_caller_is_the_anonymous_principal() {
        assert_eq!(Caller::anonymous().principal(), PrincipalId::ANONYMOUS);
    }
}
