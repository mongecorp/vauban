use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use super::{InvalidPrincipalName, PrincipalName};

/// Who an identity provider says signed in: the issuer and its subject, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalIdentity {
    pub issuer: String,
    pub subject: String,
}

/// What a verified ID token says: who, the name it offers, and how the person authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderClaims {
    pub identity: ExternalIdentity,
    /// The configured claim's value, if the token holds it as text.
    pub name: Option<String>,
    /// `amr`: the methods the person authenticated with.
    pub methods: Vec<String>,
    /// `acr`: the context class the authentication satisfied.
    pub context: Option<String>,
}

/// The `amr` values that assert a second factor (RFC 8176).
const SECOND_FACTOR_METHODS: [&str; 3] = ["mfa", "otp", "hwk"];

impl ProviderClaims {
    /// The principal name the offered name becomes, lowercased; anything else is no name.
    pub fn principal_name(&self) -> Result<PrincipalName, InvalidPrincipalName> {
        let name = self.name.as_deref().ok_or(InvalidPrincipalName)?;
        name.to_ascii_lowercase().parse()
    }

    /// Whether the token asserts a second factor: by `amr`, or by the `acr` the install requires.
    pub fn asserts_second_factor(&self, required_context: Option<&str>) -> bool {
        let asserts_by_method = self
            .methods
            .iter()
            .any(|method| SECOND_FACTOR_METHODS.contains(&method.as_str()));
        let asserts_by_context =
            required_context.is_some_and(|required| self.context.as_deref() == Some(required));
        asserts_by_method || asserts_by_context
    }
}

/// What binds one redirect to the provider to the browser it left from: the `state` its cookie
/// carries, the `nonce` the ID token must echo, and the PKCE verifier the code is exchanged with.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderSignIn {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

/// What the store keys a provider sign-in by, so a read of the table yields no `state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderStateHash(pub [u8; 32]);

fn random_text() -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    URL_SAFE_NO_PAD.encode(bytes)
}

impl ProviderSignIn {
    pub fn begin() -> Self {
        Self {
            state: random_text(),
            nonce: random_text(),
            pkce_verifier: random_text(),
        }
    }

    pub fn state_hash(state: &str) -> ProviderStateHash {
        ProviderStateHash(Sha256::digest(state.as_bytes()).into())
    }
}

impl fmt::Debug for ProviderSignIn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProviderSignIn(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(name: Option<&str>, methods: &[&str], context: Option<&str>) -> ProviderClaims {
        ProviderClaims {
            identity: ExternalIdentity {
                issuer: "https://id.example".to_owned(),
                subject: "248289761001".to_owned(),
            },
            name: name.map(str::to_owned),
            methods: methods.iter().map(|method| (*method).to_owned()).collect(),
            context: context.map(str::to_owned),
        }
    }

    #[test]
    fn the_offered_name_becomes_a_principal_name_as_written() {
        let named = claims(Some("alex.martin"), &[], None).principal_name();
        assert_eq!(named.unwrap().to_string(), "alex.martin");
    }

    #[test]
    fn the_offered_name_is_lowercased() {
        let named = claims(Some("Alex.Martin"), &[], None).principal_name();
        assert_eq!(named.unwrap().to_string(), "alex.martin");
    }

    #[test]
    fn an_offered_name_from_another_script_is_no_name() {
        let named = claims(Some("аlex"), &[], None).principal_name();
        assert_eq!(named, Err(InvalidPrincipalName));
    }

    #[test]
    fn an_offered_name_outside_the_rule_is_no_name() {
        let named = claims(Some("alex@example.com"), &[], None).principal_name();
        assert_eq!(named, Err(InvalidPrincipalName));
    }

    #[test]
    fn a_token_offering_no_name_gives_none() {
        assert_eq!(
            claims(None, &[], None).principal_name(),
            Err(InvalidPrincipalName)
        );
    }

    #[test]
    fn each_second_factor_method_asserts_a_second_factor() {
        for method in ["mfa", "otp", "hwk"] {
            assert!(claims(None, &["pwd", method], None).asserts_second_factor(None));
        }
    }

    #[test]
    fn a_password_alone_asserts_no_second_factor() {
        assert!(!claims(None, &["pwd"], None).asserts_second_factor(None));
    }

    #[test]
    fn the_required_context_asserts_a_second_factor() {
        let gold = claims(None, &["pwd"], Some("gold"));
        assert!(gold.asserts_second_factor(Some("gold")));
    }

    #[test]
    fn another_context_than_the_required_one_asserts_no_second_factor() {
        let silver = claims(None, &["pwd"], Some("silver"));
        assert!(!silver.asserts_second_factor(Some("gold")));
    }

    #[test]
    fn a_context_asserts_nothing_when_none_is_required() {
        let gold = claims(None, &["pwd"], Some("gold"));
        assert!(!gold.asserts_second_factor(None));
    }

    #[test]
    fn two_sign_ins_never_share_a_state_a_nonce_or_a_verifier() {
        let (first, second) = (ProviderSignIn::begin(), ProviderSignIn::begin());
        assert_ne!(first.state, second.state);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.pkce_verifier, second.pkce_verifier);
    }

    #[test]
    fn a_sign_in_never_shows_its_secrets_in_debug_output() {
        let sign_in = ProviderSignIn::begin();
        let shown = format!("{sign_in:?}");
        assert!(!shown.contains(&sign_in.state) && !shown.contains(&sign_in.pkce_verifier));
    }
}
