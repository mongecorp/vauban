//! Whom a repository trusts to sign what it holds: signers named by identity and issuer, and keys.

use uuid::Uuid;

use super::{Assurance, Signer, declared_key};
use crate::contract::{SignatureShortfall, SignatureStanding};

/// A repository's trust policy, as last declared; a repository that declared none trusts nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    pub repository: Uuid,
    pub version: i64,
    pub signers: Vec<Signer>,
    pub keys: Vec<String>,
}

/// What is declared of a trust policy, before it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDeclaration {
    pub signers: Vec<Signer>,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UntrustworthyDeclaration {
    #[error("a signer names no identity or no issuer")]
    UnnamedSigner,
    #[error("a signer's identity or issuer holds a null character")]
    NullInSigner,
    /// The key, by its place in the declaration counting from 1.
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
    pub fn declared(
        &self,
        declaration: TrustDeclaration,
    ) -> Result<Self, UntrustworthyDeclaration> {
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
        let keys = declaration
            .keys
            .iter()
            .enumerate()
            .map(|(position, key)| {
                declared_key(key)
                    .map(|declared| declared.key)
                    .ok_or(UntrustworthyDeclaration::UnusableKey(position + 1))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            repository: self.repository,
            version: self.version + 1,
            signers: declaration.signers,
            keys,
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

    /// How an artefact whose verified signatures were made by `signed_by`, each vouched for as
    /// logged by its assurance, stands here; a proved signature is preferred to a promised one.
    pub fn standing(&self, signed_by: &[(Signer, Assurance)]) -> SignatureStanding {
        if self.signers.is_empty() && !self.keys.is_empty() {
            return SignatureStanding::Untrusted(SignatureShortfall::KeysNotVerified);
        }
        let trusted = signed_by
            .iter()
            .filter(|(signer, _)| self.trusts(signer))
            .min_by_key(|(_, assurance)| *assurance == Assurance::SignedPromise);
        if let Some((signer, assurance)) = trusted {
            return SignatureStanding::Trusted {
                identity: signer.identity.clone(),
                issuer: signer.issuer.clone(),
                is_promised_only: *assurance == Assurance::SignedPromise,
            };
        }
        match signed_by.first() {
            None => SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            Some((signer, _)) => {
                SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                    identity: signer.identity.clone(),
                    issuer: Some(signer.issuer.clone()),
                })
            }
        }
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

    fn proved(signer: Signer) -> (Signer, Assurance) {
        (signer, Assurance::InclusionProof)
    }

    fn promised(signer: Signer) -> (Signer, Assurance) {
        (signer, Assurance::SignedPromise)
    }

    fn declared(
        signers: &[(&str, &str)],
        keys: &[&str],
    ) -> Result<TrustPolicy, UntrustworthyDeclaration> {
        let declaration = TrustDeclaration {
            signers: signers
                .iter()
                .map(|(identity, issuer)| Signer {
                    identity: (*identity).to_owned(),
                    issuer: (*issuer).to_owned(),
                })
                .collect(),
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
        };
        TrustPolicy::none(repository()).declared(declaration)
    }

    #[test]
    fn a_repository_that_declared_no_policy_trusts_nobody() {
        assert!(!TrustPolicy::none(repository()).trusts(&release()));
    }

    #[test]
    fn trusts_a_signer_it_names_by_identity_and_issuer() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert!(policy.trusts(&release()));
    }

    #[test]
    fn trusts_no_identity_vouched_for_by_another_issuer() {
        let policy = declared(&[(WORKFLOW, GOOGLE)], &[]).expect("a trustworthy declaration");

        assert!(!policy.trusts(&release()));
    }

    #[test]
    fn trusts_nobody_by_a_declared_key_alone() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert!(!policy.trusts(&release()));
    }

    #[test]
    fn withdrawing_every_signer_is_the_next_version_and_trusts_nobody() {
        let trusting = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");
        let nobody = TrustDeclaration {
            signers: Vec::new(),
            keys: Vec::new(),
        };

        let withdrawn = trusting
            .declared(nobody)
            .expect("a trustworthy declaration");

        assert_eq!(
            (withdrawn.version, withdrawn.trusts(&release())),
            (2, false)
        );
    }

    #[test]
    fn stands_an_artefact_signed_by_a_trusted_signer_as_trusted_by_that_signer() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");
        let stranger = Signer {
            identity: WORKFLOW.to_owned(),
            issuer: GOOGLE.to_owned(),
        };

        assert_eq!(
            policy.standing(&[proved(stranger), proved(release())]),
            SignatureStanding::Trusted {
                identity: WORKFLOW.to_owned(),
                issuer: GITHUB.to_owned(),
                is_promised_only: false,
            }
        );
    }

    #[test]
    fn stands_an_artefact_a_trusted_signer_signed_on_the_log_s_promise_alone_as_promised_only() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[promised(release())]),
            SignatureStanding::Trusted {
                identity: WORKFLOW.to_owned(),
                issuer: GITHUB.to_owned(),
                is_promised_only: true,
            }
        );
    }

    #[test]
    fn prefers_a_trusted_signature_the_log_proved_to_one_it_only_promised() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[promised(release()), proved(release())]),
            SignatureStanding::Trusted {
                identity: WORKFLOW.to_owned(),
                issuer: GITHUB.to_owned(),
                is_promised_only: false,
            }
        );
    }

    #[test]
    fn stands_an_artefact_with_no_verified_signature_as_unsigned() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[]),
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
        );
    }

    #[test]
    fn stands_an_artefact_signed_only_by_signers_it_does_not_name_as_signed_by_untrusted() {
        let policy = declared(&[(WORKFLOW, GOOGLE)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[proved(release())]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GITHUB.to_owned()),
            })
        );
    }

    #[test]
    fn stands_every_artefact_as_unverified_by_key_where_it_trusts_keys_alone() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!(
            (policy.standing(&[proved(release())]), policy.standing(&[])),
            (
                SignatureStanding::Untrusted(SignatureShortfall::KeysNotVerified),
                SignatureStanding::Untrusted(SignatureShortfall::KeysNotVerified)
            )
        );
    }

    #[test]
    fn stands_an_artefact_signed_where_no_policy_was_declared_as_signed_by_untrusted() {
        assert_eq!(
            TrustPolicy::none(repository()).standing(&[proved(release())]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GITHUB.to_owned()),
            })
        );
    }

    #[test]
    fn is_one_version_on_from_the_policy_it_replaces() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!((policy.version, policy.keys), (1, vec![KEY.to_owned()]));
    }

    #[test]
    fn keeps_the_public_key_alone_of_a_key_declared_with_text_around_it() {
        let named = format!("the release key\n{KEY}");

        let policy = declared(&[], &[&named]).expect("a usable key");

        assert_eq!(policy.keys, vec![KEY.to_owned()]);
    }

    #[test]
    fn refuses_a_key_declared_beside_another_block_by_its_position() {
        let two = format!("{KEY}{KEY}");

        assert_eq!(
            declared(&[], &[KEY, &two]),
            Err(UntrustworthyDeclaration::UnusableKey(2))
        );
    }

    #[test]
    fn refuses_a_signer_whose_name_holds_a_null_character() {
        assert_eq!(
            declared(&[("release\u{0}", GITHUB)], &[]),
            Err(UntrustworthyDeclaration::NullInSigner)
        );
    }

    #[test]
    fn refuses_a_signer_naming_no_issuer() {
        assert_eq!(
            declared(&[(WORKFLOW, "")], &[]),
            Err(UntrustworthyDeclaration::UnnamedSigner)
        );
    }

    #[test]
    fn refuses_a_key_holding_a_null_character() {
        let key = format!("{KEY}\u{0}");

        assert_eq!(
            declared(&[], &[&key]),
            Err(UntrustworthyDeclaration::UnusableKey(1))
        );
    }

    #[test]
    fn refuses_a_key_of_a_kind_no_signature_is_verified_with() {
        let secp256k1 = "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEim6U1V0Q5tj9bpWOVYtqxJcxDzb0XaYR\nme2eCaiWFhRqN/F9fXC2Bq2Y5KhF+KlbZYIqxcpERrUg6BNkhHrj7Q==\n-----END PUBLIC KEY-----\n";

        assert_eq!(
            declared(&[], &[KEY, secp256k1]),
            Err(UntrustworthyDeclaration::UnusableKey(2))
        );
    }

    #[test]
    fn refuses_a_key_no_signature_can_be_verified_with() {
        assert_eq!(
            declared(&[], &[KEY, "not a key"]),
            Err(UntrustworthyDeclaration::UnusableKey(2))
        );
    }
}
