//! Whom a repository trusts to sign what it holds: signers named by identity and issuer, and keys.

use serde::Deserialize;
use sigstore::crypto::CosignVerificationKey;
use uuid::Uuid;

use super::Signer;

/// A repository's trust policy, as last declared; a repository that declared none trusts nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    pub repository: Uuid,
    pub version: i64,
    pub signers: Vec<Signer>,
    pub keys: Vec<String>,
}

/// What is declared of a trust policy, before it is kept.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustDeclaration {
    #[serde(default)]
    pub signers: Vec<DeclaredSigner>,
    #[serde(default)]
    pub keys: Vec<String>,
}

/// A signer as a declaration names it: nothing but an identity and an issuer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredSigner {
    pub identity: String,
    pub issuer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UntrustworthyDeclaration {
    #[error("the declaration cannot be read: {0}")]
    Unreadable(String),
    #[error("a signer names no identity or no issuer")]
    UnnamedSigner,
    #[error("a signer's identity or issuer holds a null character")]
    NullInSigner,
    #[error("key {0} is not a public key a signature can be verified with")]
    UnusableKey(usize),
}

impl TrustPolicy {
    /// The policy of a repository that declared none.
    pub fn none(repository: Uuid) -> Self {
        Self {
            repository,
            version: 0,
            signers: Vec::new(),
            keys: Vec::new(),
        }
    }

    /// The policy `declaration` makes of this one, one version on.
    pub fn declared(&self, declaration: &[u8]) -> Result<Self, UntrustworthyDeclaration> {
        let declaration: TrustDeclaration = serde_json::from_slice(declaration)
            .map_err(|error| UntrustworthyDeclaration::Unreadable(error.to_string()))?;
        if declaration
            .signers
            .iter()
            .any(|signer| signer.identity.is_empty() || signer.issuer.is_empty())
        {
            return Err(UntrustworthyDeclaration::UnnamedSigner);
        }
        if declaration
            .signers
            .iter()
            .any(|signer| signer.identity.contains('\0') || signer.issuer.contains('\0'))
        {
            return Err(UntrustworthyDeclaration::NullInSigner);
        }
        if let Some(unusable) = declaration.keys.iter().position(|key| {
            key.contains('\0') || CosignVerificationKey::try_from_pem(key.as_bytes()).is_err()
        }) {
            return Err(UntrustworthyDeclaration::UnusableKey(unusable));
        }
        Ok(Self {
            repository: self.repository,
            version: self.version + 1,
            signers: declaration
                .signers
                .into_iter()
                .map(|signer| Signer {
                    identity: signer.identity,
                    issuer: signer.issuer,
                })
                .collect(),
            keys: declaration.keys,
        })
    }

    /// Whether this policy trusts exactly whom `other` does.
    pub fn trusts_alike(&self, other: &Self) -> bool {
        (&self.signers, &self.keys) == (&other.signers, &other.keys)
    }

    /// Whether `signer` is trusted here: named by both identity and issuer. A declared key trusts
    /// no signer, as nothing is verified by a key yet.
    pub fn trusts(&self, signer: &Signer) -> bool {
        self.signers.contains(signer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";
    const WORKFLOW: &str =
        "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
    const GITHUB: &str = "https://token.actions.githubusercontent.com";
    const GOOGLE: &str = "https://accounts.google.com";

    fn repository() -> Uuid {
        Uuid::from_u128(1)
    }

    fn release() -> Signer {
        Signer {
            identity: WORKFLOW.to_owned(),
            issuer: GITHUB.to_owned(),
        }
    }

    fn declared(declaration: serde_json::Value) -> Result<TrustPolicy, UntrustworthyDeclaration> {
        TrustPolicy::none(repository()).declared(declaration.to_string().as_bytes())
    }

    #[test]
    fn a_repository_that_declared_no_policy_trusts_nobody() {
        assert!(!TrustPolicy::none(repository()).trusts(&release()));
    }

    #[test]
    fn trusts_a_signer_it_names_by_identity_and_issuer() {
        let policy = declared(serde_json::json!({
            "signers": [{ "identity": WORKFLOW, "issuer": GITHUB }],
        }))
        .expect("a readable declaration");

        assert!(policy.trusts(&release()));
    }

    #[test]
    fn trusts_no_identity_vouched_for_by_another_issuer() {
        let policy = declared(serde_json::json!({
            "signers": [{ "identity": WORKFLOW, "issuer": GOOGLE }],
        }))
        .expect("a readable declaration");

        assert!(!policy.trusts(&release()));
    }

    #[test]
    fn trusts_nobody_by_a_declared_key_alone() {
        let policy = declared(serde_json::json!({ "keys": [KEY] })).expect("a usable key");

        assert!(!policy.trusts(&release()));
    }

    #[test]
    fn is_one_version_on_from_the_policy_it_replaces() {
        let policy = declared(serde_json::json!({ "keys": [KEY] })).expect("a usable key");

        assert_eq!((policy.version, policy.keys), (1, vec![KEY.to_owned()]));
    }

    #[test]
    fn refuses_a_declaration_naming_a_field_it_does_not_know() {
        assert!(matches!(
            declared(serde_json::json!({ "signer": [] })),
            Err(UntrustworthyDeclaration::Unreadable(_))
        ));
    }

    #[test]
    fn refuses_a_signer_naming_a_field_it_does_not_know() {
        assert!(matches!(
            declared(serde_json::json!({
                "signers": [{ "identity": WORKFLOW, "issuer": GITHUB, "ref": "refs/tags/v1" }],
            })),
            Err(UntrustworthyDeclaration::Unreadable(_))
        ));
    }

    #[test]
    fn refuses_a_signer_whose_name_holds_a_null_character() {
        assert_eq!(
            declared(serde_json::json!({
                "signers": [{ "identity": "release\u{0}", "issuer": GITHUB }],
            })),
            Err(UntrustworthyDeclaration::NullInSigner)
        );
    }

    #[test]
    fn refuses_a_signer_naming_no_issuer() {
        assert_eq!(
            declared(serde_json::json!({
                "signers": [{ "identity": WORKFLOW, "issuer": "" }],
            })),
            Err(UntrustworthyDeclaration::UnnamedSigner)
        );
    }

    #[test]
    fn refuses_a_key_holding_a_null_character() {
        let key = format!("{KEY}\u{0}");

        assert_eq!(
            declared(serde_json::json!({ "keys": [key] })),
            Err(UntrustworthyDeclaration::UnusableKey(0))
        );
    }

    #[test]
    fn refuses_a_key_no_signature_can_be_verified_with() {
        assert_eq!(
            declared(serde_json::json!({ "keys": [KEY, "not a key"] })),
            Err(UntrustworthyDeclaration::UnusableKey(1))
        );
    }
}
