use std::fmt;
use std::str::FromStr;

pub use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder, WebauthnError};

/// The install as a WebAuthn relying party: the host of its public URL is the RP ID, and that
/// URL's origin the only one a passkey may answer from. Every passkey verifies its user, and
/// none is asked for an attestation.
pub struct PasskeyRelyingParty {
    webauthn: Webauthn,
    rp_id: String,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidPublicUrl {
    #[error("the public URL is not a URL")]
    Url,
    #[error("the public URL names no host")]
    Host,
    #[error("the public URL cannot serve passkeys: {0}")]
    RelyingParty(WebauthnError),
}

/// A passkey ceremony the relying party refused: the same refusal whatever the reason.
#[derive(Debug, thiserror::Error)]
#[error("the passkey was refused: {0}")]
pub struct PasskeyRefused(#[from] WebauthnError);

impl FromStr for PasskeyRelyingParty {
    type Err = InvalidPublicUrl;

    fn from_str(public_url: &str) -> Result<Self, Self::Err> {
        let origin = Url::parse(public_url).map_err(|_| InvalidPublicUrl::Url)?;
        let rp_id = origin.host_str().ok_or(InvalidPublicUrl::Host)?.to_owned();
        let webauthn = WebauthnBuilder::new(&rp_id, &origin)
            .and_then(|builder| builder.rp_name("Vauban").build())
            .map_err(InvalidPublicUrl::RelyingParty)?;
        Ok(Self { webauthn, rp_id })
    }
}

impl PasskeyRelyingParty {
    /// Begins registering a passkey for the user, excluding the credentials it already holds.
    pub fn begin_registration(
        &self,
        user: uuid::Uuid,
        name: &str,
        holding: Vec<CredentialID>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), PasskeyRefused> {
        Ok(self
            .webauthn
            .start_passkey_registration(user, name, name, Some(holding))?)
    }

    pub fn finish_registration(
        &self,
        credential: &RegisterPublicKeyCredential,
        ceremony: &PasskeyRegistration,
    ) -> Result<Passkey, PasskeyRefused> {
        Ok(self
            .webauthn
            .finish_passkey_registration(credential, ceremony)?)
    }

    /// Challenges the holder of one of these passkeys to prove it, verifying its user.
    pub fn begin_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), PasskeyRefused> {
        Ok(self.webauthn.start_passkey_authentication(passkeys)?)
    }

    /// Verifies the answer to the challenge, refusing one whose counter has not moved on from
    /// the counter the challenge was begun with.
    pub fn finish_authentication(
        &self,
        credential: &PublicKeyCredential,
        ceremony: &PasskeyAuthentication,
    ) -> Result<AuthenticationResult, PasskeyRefused> {
        Ok(self
            .webauthn
            .finish_passkey_authentication(credential, ceremony)?)
    }
}

impl fmt::Debug for PasskeyRelyingParty {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyRelyingParty")
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_of_the_public_url_is_the_relying_party_id() {
        let relying_party: PasskeyRelyingParty = "https://vauban.example".parse().unwrap();
        assert_eq!(relying_party.rp_id, "vauban.example");
    }

    #[test]
    fn a_public_url_without_a_host_serves_no_passkey() {
        assert!(matches!(
            "data:text/plain,vauban".parse::<PasskeyRelyingParty>(),
            Err(InvalidPublicUrl::Host)
        ));
    }

    #[test]
    fn text_that_is_no_url_serves_no_passkey() {
        assert!(matches!(
            "vauban".parse::<PasskeyRelyingParty>(),
            Err(InvalidPublicUrl::Url)
        ));
    }
}
