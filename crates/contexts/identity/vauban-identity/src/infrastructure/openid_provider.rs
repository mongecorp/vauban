//! The external identity provider as an OpenID Connect relying party sees it (SAD §4.6.2, §4.6.6).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use openidconnect::core::{
    CoreAuthPrompt, CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreIdTokenClaims,
    CoreIdTokenVerifier, CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope,
    SignatureVerificationError, TokenResponse,
};
use tokio::sync::Mutex;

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

/// One provider, found by discovery from its issuer; its keys are kept, and fetched again from
/// its published key set when a token names one not yet known.
pub struct OpenIdProvider {
    issuer: IssuerUrl,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_uri: RedirectUrl,
    name_claim: String,
    http: reqwest::Client,
    discovered: Mutex<Option<CoreProviderMetadata>>,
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
        let http = vauban_tls::http_client()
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
            discovered: Mutex::new(None),
        })
    }

    /// The provider's metadata and keys as last discovered; discovered now if never.
    async fn metadata(&self) -> Result<CoreProviderMetadata, ProviderError> {
        let mut discovered = self.discovered.lock().await;
        if let Some(metadata) = discovered.as_ref() {
            return Ok(metadata.clone());
        }
        let metadata = self.discover().await?;
        *discovered = Some(metadata.clone());
        Ok(metadata)
    }

    /// Discovers the provider again, for a key one of its tokens names that is not yet known.
    async fn rediscover(&self) -> Result<CoreProviderMetadata, ProviderError> {
        let metadata = self.discover().await?;
        *self.discovered.lock().await = Some(metadata.clone());
        Ok(metadata)
    }

    async fn discover(&self) -> Result<CoreProviderMetadata, ProviderError> {
        CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http)
            .await
            .map_err(|error| ProviderError::Unreachable(error.to_string()))
    }

    fn client(
        &self,
        metadata: CoreProviderMetadata,
    ) -> CoreClient<
        openidconnect::EndpointSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointMaybeSet,
        openidconnect::EndpointMaybeSet,
    > {
        CoreClient::from_provider_metadata(
            metadata,
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect_uri.clone())
    }

    /// The token's claims, checked in full against the keys `metadata` publishes.
    fn verify<'t>(
        &self,
        metadata: &CoreProviderMetadata,
        token: &'t CoreIdToken,
        nonce: &Nonce,
    ) -> Result<&'t CoreIdTokenClaims, ClaimsVerificationError> {
        let verifier = CoreIdTokenVerifier::new_public_client(
            self.client_id.clone(),
            self.issuer.clone(),
            metadata.jwks().clone(),
        )
        .set_allowed_algs(ALLOWED_ALGORITHMS)
        .set_other_audience_verifier_fn(|_| true)
        .set_time_fn(|| Utc::now() - SKEW)
        .set_issue_time_verifier_fn(|issued| {
            is_within_skew(issued)
                .then_some(())
                .ok_or_else(|| "issued more than a minute away from now".to_owned())
        });
        token.claims(&verifier, nonce)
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
    async fn authorisation_url(
        &self,
        sign_in: &ProviderSignIn,
        is_reauthentication: bool,
    ) -> Result<String, ProviderError> {
        let client = self.client(self.metadata().await?);
        let verifier = PkceCodeVerifier::new(sign_in.pkce_verifier.clone());
        let (state, nonce) = (sign_in.state.clone(), sign_in.nonce.clone());
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(nonce),
            )
            .add_scope(Scope::new("profile".to_owned()))
            .set_pkce_challenge(PkceCodeChallenge::from_code_verifier_sha256(&verifier));
        if is_reauthentication {
            request = request.add_prompt(CoreAuthPrompt::Login);
        }
        let (url, _, _) = request.url();
        Ok(url.to_string())
    }

    async fn verified_claims(
        &self,
        code: &str,
        sign_in: &ProviderSignIn,
    ) -> Result<ProviderClaims, ProviderError> {
        let metadata = self.metadata().await?;
        let answer = self
            .client(metadata.clone())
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
        let nonce = Nonce::new(sign_in.nonce.clone());
        let claims = match self.verify(&metadata, token, &nonce) {
            Err(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            )) => self.verify(&self.rediscover().await?, token, &nonce),
            verified => verified,
        }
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
