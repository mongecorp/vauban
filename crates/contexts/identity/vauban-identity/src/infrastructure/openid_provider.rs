//! The external identity provider as an OpenID Connect relying party sees it (SAD §4.6.2, §4.6.6).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdTokenClaims, CoreJwsSigningAlgorithm,
    CoreProviderMetadata,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope, TokenResponse,
};

use crate::application::{IdentityProvider, ProviderError};
use crate::domain::{ExternalIdentity, ProviderClaims, ProviderSignIn};

/// How far the provider's clock may stray from ours, either way.
const SKEW: TimeDelta = TimeDelta::seconds(60);

/// How long the provider has to answer a request.
const ANSWER_TIME: Duration = Duration::from_secs(10);

/// The algorithms an ID token may be signed with: never `none`, never a symmetric one.
const ALLOWED_ALGORITHMS: [CoreJwsSigningAlgorithm; 2] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
];

/// One provider, found by discovery from its issuer on every sign-in, so its keys stay current.
pub struct OpenIdProvider {
    issuer: IssuerUrl,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_uri: RedirectUrl,
    name_claim: String,
    http: reqwest::Client,
}

#[derive(Debug, thiserror::Error)]
#[error("the identity provider's settings are invalid: {0}")]
pub struct InvalidProviderSettings(String);

impl OpenIdProvider {
    /// The provider at `issuer`, which knows Vauban as `client_id`, returning the browser to
    /// `redirect_uri`, and naming principals from `name_claim`.
    pub fn new(
        issuer: &str,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        name_claim: &str,
    ) -> Result<Self, InvalidProviderSettings> {
        let invalid = |error: &dyn std::fmt::Display| InvalidProviderSettings(error.to_string());
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(ANSWER_TIME)
            .build()
            .map_err(|error| invalid(&error))?;
        Ok(Self {
            issuer: IssuerUrl::new(issuer.to_owned()).map_err(|error| invalid(&error))?,
            client_id: ClientId::new(client_id.to_owned()),
            client_secret: ClientSecret::new(client_secret.to_owned()),
            redirect_uri: RedirectUrl::new(redirect_uri.to_owned())
                .map_err(|error| invalid(&error))?,
            name_claim: name_claim.to_owned(),
            http,
        })
    }

    async fn metadata(&self) -> Result<CoreProviderMetadata, ProviderError> {
        CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http)
            .await
            .map_err(|error| ProviderError::Unreachable(error.to_string()))
    }

    /// The configured claim as text, read from the token's payload once its signature verified.
    fn offered_name(&self, verified_token: &str) -> Option<String> {
        let payload = verified_token.split('.').nth(1)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        Some(claims.get(&self.name_claim)?.as_str()?.to_owned())
    }

    fn authorised_party_is_vauban(&self, claims: &CoreIdTokenClaims) -> bool {
        let party = claims.authorized_party().map(|party| party.as_str());
        match party {
            Some(party) => party == self.client_id.as_str(),
            None => claims.audiences().len() == 1,
        }
    }
}

fn is_within_skew(time: DateTime<Utc>) -> bool {
    (Utc::now() - time).abs() <= SKEW
}

impl IdentityProvider for OpenIdProvider {
    async fn authorisation_url(&self, sign_in: &ProviderSignIn) -> Result<String, ProviderError> {
        let client = CoreClient::from_provider_metadata(
            self.metadata().await?,
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect_uri.clone());
        let verifier = PkceCodeVerifier::new(sign_in.pkce_verifier.clone());
        let (state, nonce) = (sign_in.state.clone(), sign_in.nonce.clone());
        let (url, _, _) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(nonce),
            )
            .add_scope(Scope::new("profile".to_owned()))
            .set_pkce_challenge(PkceCodeChallenge::from_code_verifier_sha256(&verifier))
            .url();
        Ok(url.to_string())
    }

    async fn verified_claims(
        &self,
        code: &str,
        sign_in: &ProviderSignIn,
    ) -> Result<ProviderClaims, ProviderError> {
        let client = CoreClient::from_provider_metadata(
            self.metadata().await?,
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect_uri.clone());
        let answer = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|error| ProviderError::Unreachable(error.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(sign_in.pkce_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(|error| match error {
                RequestTokenError::ServerResponse(refusal) => {
                    ProviderError::TokenRefused(refusal.to_string())
                }
                other => ProviderError::Unreachable(other.to_string()),
            })?;
        let token = answer
            .id_token()
            .ok_or_else(|| ProviderError::TokenRefused("no ID token".to_owned()))?;
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs(ALLOWED_ALGORITHMS)
            .set_other_audience_verifier_fn(|_| true)
            .set_time_fn(|| Utc::now() - SKEW)
            .set_issue_time_verifier_fn(|issued| {
                is_within_skew(issued)
                    .then_some(())
                    .ok_or_else(|| "issued more than a minute away from now".to_owned())
            });
        let claims = token
            .claims(&verifier, &Nonce::new(sign_in.nonce.clone()))
            .map_err(|error| ProviderError::TokenRefused(error.to_string()))?;
        if !self.authorised_party_is_vauban(claims) {
            return Err(ProviderError::TokenRefused(
                "another party is authorised".to_owned(),
            ));
        }
        Ok(ProviderClaims {
            identity: ExternalIdentity {
                issuer: claims.issuer().as_str().to_owned(),
                subject: claims.subject().as_str().to_owned(),
            },
            name: self.offered_name(&token.to_string()),
            methods: claims
                .auth_method_refs()
                .into_iter()
                .flatten()
                .map(|method| method.as_str().to_owned())
                .collect(),
            context: claims
                .auth_context_ref()
                .map(|context| context.as_str().to_owned()),
        })
    }
}
