use subtle::ConstantTimeEq;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, PrincipalId, Resource,
};

use super::{
    IdentityProvider, IdentityStoreError, OwnCredentials, OwnCredentialsError, ProviderCreation,
    ProviderError, ProviderPrincipals, ProviderSignIns, SecondFactorPolicy, Sessions, SignedIn,
    SignedInPrincipal, arrivals::record_received,
};
use crate::domain::{PROVIDER_SIGN_IN_LIFETIME, ProviderClaims, ProviderSignIn, SessionSecret};

/// The browser back from the provider: the state its cookie carries, and the state and code the
/// provider sent it back with.
pub struct ProviderReturn<'a> {
    pub cookie_state: Option<&'a str>,
    pub state: &'a str,
    pub code: &'a str,
}

/// Where a provider sign-in finds its principal, the sign-in it returns to, and the session it
/// opens, under the install's second-factor policy.
pub struct ProviderSignInStores<'a, P, R, S, X> {
    pub principals: &'a P,
    pub sign_ins: &'a R,
    pub sessions: &'a S,
    pub policy: &'a X,
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderSignInError {
    #[error("no sign-in through the identity provider awaits this return")]
    Unknown,
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error("the identity provider asserted no second factor, which the install requires")]
    SecondFactorMissing,
    #[error("the identity provider offered no name a principal may hold")]
    NameInvalid,
    #[error("another principal holds the name the identity provider offered")]
    NameTaken,
    #[error("the principal the identity provider names is not active")]
    Inactive,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
}

/// Starts a sign-in through the provider: answers it, and where to send the browser.
pub async fn begin_provider_sign_in(
    provider: &impl IdentityProvider,
    sign_ins: &impl ProviderSignIns,
    is_reauthentication: bool,
) -> Result<(ProviderSignIn, String), ProviderSignInError> {
    let sign_in = ProviderSignIn::begin();
    let authorisation_url = provider
        .authorisation_url(&sign_in, is_reauthentication)
        .await?;
    sign_ins.begin(&sign_in).await?;
    Ok((sign_in, authorisation_url))
}

/// Completes a sign-in through the provider with the same session a password opens; the
/// provider's factors stand in for the local second step.
pub async fn complete_provider_sign_in(
    provider: &impl IdentityProvider,
    stores: ProviderSignInStores<
        '_,
        impl ProviderPrincipals,
        impl ProviderSignIns,
        impl Sessions,
        impl SecondFactorPolicy,
    >,
    recorded: &OwnCredentials<'_, impl Authorisation, impl Audit>,
    required_context: Option<&str>,
    returned: ProviderReturn<'_>,
) -> Result<SignedIn, ProviderSignInError> {
    let sign_in = take(stores.sign_ins, &returned).await?;
    let claims = provider.verified_claims(returned.code, &sign_in).await?;
    let known = stores.principals.find(&claims.identity).await?;
    let known_id = known.as_ref().map(|known| known.principal.id);
    if known.as_ref().is_some_and(|known| !known.is_active) {
        refuse(recorded, known_id).await;
        return Err(ProviderSignInError::Inactive);
    }
    if stores.policy.is_required().await? && !claims.asserts_second_factor(required_context) {
        refuse(recorded, known_id).await;
        return Err(ProviderSignInError::SecondFactorMissing);
    }
    let principal = match known {
        Some(known) => known.principal,
        None => create(stores.principals, recorded, &claims).await?,
    };
    let secret = SessionSecret::generate();
    stores.sessions.open(&secret.hash(), principal.id).await?;
    Ok(SignedIn { secret, principal })
}

/// Closes the sign-ins whose browser never came back.
pub async fn close_ended_provider_sign_ins(
    sign_ins: &impl ProviderSignIns,
) -> Result<u64, IdentityStoreError> {
    sign_ins.close_older_than(PROVIDER_SIGN_IN_LIFETIME).await
}

/// The sign-in the return belongs to, taken so its state is used once.
async fn take(
    sign_ins: &impl ProviderSignIns,
    returned: &ProviderReturn<'_>,
) -> Result<ProviderSignIn, ProviderSignInError> {
    let is_the_cookies = returned.cookie_state.is_some_and(|cookie_state| {
        bool::from(cookie_state.as_bytes().ct_eq(returned.state.as_bytes()))
    });
    if !is_the_cookies {
        return Err(ProviderSignInError::Unknown);
    }
    let held = sign_ins
        .take(&ProviderSignIn::state_hash(returned.state))
        .await?
        .filter(|held| held.age <= PROVIDER_SIGN_IN_LIFETIME)
        .ok_or(ProviderSignInError::Unknown)?;
    Ok(ProviderSignIn {
        state: returned.state.to_owned(),
        nonce: held.nonce,
        pkce_verifier: held.pkce_verifier,
    })
}

async fn create(
    principals: &impl ProviderPrincipals,
    recorded: &OwnCredentials<'_, impl Authorisation, impl Audit>,
    claims: &ProviderClaims,
) -> Result<SignedInPrincipal, ProviderSignInError> {
    let name = claims
        .principal_name()
        .map_err(|_| ProviderSignInError::NameInvalid)?;
    match principals.create(&claims.identity, &name).await? {
        ProviderCreation::Created(arrival) => {
            let id = arrival.principal;
            let decision = recorded.decide(id).await?;
            recorded
                .record(&decision, AuditCode::ProviderPrincipalCreated)
                .await;
            record_received(recorded.audit, &decision, arrival).await;
            Ok(SignedInPrincipal { id, name })
        }
        ProviderCreation::NameHeldBy(holder) => {
            refuse(recorded, Some(holder)).await;
            Err(ProviderSignInError::NameTaken)
        }
    }
}

/// Records a refused sign-in, about the principal it concerns, as the anonymous caller's.
async fn refuse(
    recorded: &OwnCredentials<'_, impl Authorisation, impl Audit>,
    about: Option<PrincipalId>,
) {
    let decided = recorded
        .authorisation
        .check(PrincipalId::ANONYMOUS, Action::Write, Resource::install())
        .await;
    let decision = match decided {
        Ok(decision) => decision,
        Err(error) => {
            tracing::error!(%error, "a refused provider sign-in could not be decided");
            return;
        }
    };
    let event = AuditEvent {
        code: AuditCode::ProviderSignInRefused,
        artefact: None,
        principal: about,
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = recorded.audit.record(&decision, event).await {
        tracing::error!(%error, "a refused provider sign-in could not be audited");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::HeldProviderSignIn;

    #[test]
    fn a_held_sign_in_never_shows_its_nonce_or_verifier_in_debug_output() {
        let held = HeldProviderSignIn {
            nonce: "the-nonce-sent".to_owned(),
            pkce_verifier: "the-pkce-verifier".to_owned(),
            age: Duration::ZERO,
        };
        let shown = format!("{held:?}");
        assert!(!shown.contains("the-nonce-sent") && !shown.contains("the-pkce-verifier"));
    }
}
