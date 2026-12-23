//! Whom a repository trusts to sign what it holds: signers named by identity and issuer, workflows
//! on any version tag, and keys; and the signature algorithms it accepts.

use uuid::Uuid;

use super::{
    Assurance, KeptSigner, KeyChecks, KeyDescription, SignatureAlgorithms, Signer, TrustedWorkflow,
    VERIFIED_ALGORITHMS, declared_key, described,
};
use crate::contract::{SignatureShortfall, SignatureStanding};

/// A repository's trust policy, as last declared; a repository that declared none trusts nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    pub repository: Uuid,
    pub version: i64,
    pub signers: Vec<Signer>,
    pub workflows: Vec<TrustedWorkflow>,
    pub keys: Vec<String>,
    /// The only algorithms accepted; every one Vauban verifies where none is declared.
    pub algorithms: Option<Vec<String>>,
}

/// The most keys one trust declares: each signature made with a key is checked against every key
/// in force.
pub const MOST_KEYS_TRUSTED: usize = 16;

/// What is declared of a trust policy, before it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDeclaration {
    pub signers: Vec<Signer>,
    pub workflows: Vec<TrustedWorkflow>,
    pub keys: Vec<String>,
    pub algorithms: Option<Vec<String>>,
}

impl TrustDeclaration {
    /// Each identity and each workflow declared, with its issuer.
    fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        let identities = self
            .signers
            .iter()
            .map(|signer| (signer.identity.as_str(), signer.issuer.as_str()));
        let workflows = self
            .workflows
            .iter()
            .map(|trusted| (trusted.workflow.as_str(), trusted.issuer.as_str()));
        identities.chain(workflows)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UntrustworthyDeclaration {
    #[error("a signer names no `identity` and no `workflow`, or no `issuer`")]
    UnnamedSigner,
    #[error("a signer names both an `identity` and a `workflow`")]
    TwiceNamedSigner,
    #[error("a `workflow` is not its https address without the `@` and the ref that follow it")]
    WorkflowWithARef,
    #[error("a signer's identity or issuer holds a null character")]
    NullInSigner,
    /// The key, by its place in the declaration counting from 1.
    #[error("key {0} is not a public key a signature can be verified with")]
    UnusableKey(usize),
    #[error("a trust declares at most {MOST_KEYS_TRUSTED} keys")]
    TooManyKeys,
    #[error(
        "`{0}` is not an algorithm Vauban verifies: it verifies {verified}",
        verified = VERIFIED_ALGORITHMS.join(", ")
    )]
    UnverifiedAlgorithm(String),
    #[error("`algorithms` names none; leave it out to accept every one Vauban verifies")]
    NoAlgorithm,
}

impl TrustPolicy {
    /// The policy of a repository that declared none.
    pub fn none(repository: Uuid) -> Self {
        Self {
            repository,
            version: 0,
            signers: Vec::new(),
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: None,
        }
    }

    /// The policy `declaration` makes of this one, one version on.
    pub fn declared(
        &self,
        declaration: TrustDeclaration,
    ) -> Result<Self, UntrustworthyDeclaration> {
        if declaration
            .names()
            .any(|(name, issuer)| name.is_empty() || issuer.is_empty())
        {
            return Err(UntrustworthyDeclaration::UnnamedSigner);
        }
        if declaration
            .names()
            .any(|(name, issuer)| name.contains('\0') || issuer.contains('\0'))
        {
            return Err(UntrustworthyDeclaration::NullInSigner);
        }
        if !declaration
            .workflows
            .iter()
            .all(TrustedWorkflow::is_an_address_without_a_ref)
        {
            return Err(UntrustworthyDeclaration::WorkflowWithARef);
        }
        if declaration.keys.len() > MOST_KEYS_TRUSTED {
            return Err(UntrustworthyDeclaration::TooManyKeys);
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
            workflows: declaration.workflows,
            keys,
            algorithms: declaration.algorithms.map(only_verified).transpose()?,
        })
    }

    /// Whether this policy trusts exactly whom `other` does, by the same algorithms.
    pub fn trusts_alike(&self, other: &Self) -> bool {
        (&self.signers, &self.workflows, &self.keys, &self.algorithms)
            == (
                &other.signers,
                &other.workflows,
                &other.keys,
                &other.algorithms,
            )
    }

    /// Whether `signer` is trusted here: named by both identity and issuer, or a trusted workflow
    /// run for a version tag. A declared key trusts what was signed with it, not a signer.
    pub fn trusts(&self, signer: &Signer) -> bool {
        self.signers.contains(signer)
            || self
                .workflows
                .iter()
                .any(|trusted| trusted.is_signing_as(signer))
    }

    /// Why a trusted signature resting on `algorithms` does not count here; none when it does.
    pub fn unaccepted(
        &self,
        algorithms: Option<&SignatureAlgorithms>,
    ) -> Option<SignatureShortfall> {
        let accepted = self.algorithms.as_ref()?;
        let Some(SignatureAlgorithms { key, log }) = algorithms else {
            return Some(SignatureShortfall::AlgorithmNotKnown);
        };
        if !accepted.contains(key) {
            return Some(SignatureShortfall::AlgorithmNotAccepted {
                algorithm: key.clone(),
            });
        }
        (!accepted.contains(log)).then(|| SignatureShortfall::LogAlgorithmNotAccepted {
            algorithm: log.clone(),
        })
    }

    /// How an artefact stands here whose verified signatures were made by `signed_by`, and whose
    /// signatures made with a key were checked as `keyed` says. A trusted signer is preferred to a
    /// trusted key, and a proved signature to a promised one; a key declared here that a signature
    /// was not yet checked against leaves it under way. Only a signature whose algorithms are
    /// accepted counts; one not read yet is told before one refused, since it may still count.
    pub fn standing(&self, signed_by: &[KeptSigner], keyed: &[KeyChecks]) -> SignatureStanding {
        let trusted: Vec<(&KeptSigner, Option<SignatureShortfall>)> = signed_by
            .iter()
            .filter(|kept| self.trusts(&kept.signer))
            .map(|kept| (kept, self.unaccepted(kept.algorithms.as_ref())))
            .collect();
        let accepted = trusted
            .iter()
            .filter(|(_, unaccepted)| unaccepted.is_none())
            .min_by_key(|(kept, _)| kept.assurance == Assurance::SignedPromise);
        if let Some((kept, _)) = accepted {
            return SignatureStanding::Trusted {
                identity: kept.signer.identity.clone(),
                issuer: kept.signer.issuer.clone(),
                is_promised_only: kept.assurance == Assurance::SignedPromise,
            };
        }
        let keys: Vec<KeyDescription> = self.keys.iter().filter_map(|key| described(key)).collect();
        let (accepted_keys, unaccepted_keys): (Vec<_>, Vec<_>) =
            keys.iter().partition(|key| self.accepts(key.algorithm));
        let signed_with = |key: &&&KeyDescription| {
            keyed
                .iter()
                .any(|checks| checks.is_verified_with(&key.fingerprint))
        };
        if let Some(key) = accepted_keys.iter().find(signed_with) {
            return SignatureStanding::TrustedKey {
                fingerprint: key.fingerprint.clone(),
            };
        }
        let is_under_way = keyed.iter().any(|checks| {
            accepted_keys
                .iter()
                .any(|key| !checks.is_checked_against(&key.fingerprint))
        });
        if is_under_way {
            return SignatureStanding::Untrusted(SignatureShortfall::CheckUnderWay);
        }
        let unaccepted_signer = trusted
            .into_iter()
            .filter_map(|(_, unaccepted)| unaccepted)
            .min_by_key(|unaccepted| *unaccepted != SignatureShortfall::AlgorithmNotKnown);
        let unaccepted_key = || {
            unaccepted_keys.iter().find(signed_with).map(|key| {
                SignatureShortfall::AlgorithmNotAccepted {
                    algorithm: key.algorithm.to_owned(),
                }
            })
        };
        if let Some(unaccepted) = unaccepted_signer.or_else(unaccepted_key) {
            return SignatureStanding::Untrusted(unaccepted);
        }
        SignatureStanding::Untrusted(match (signed_by.first(), keyed.is_empty()) {
            (Some(kept), _) => SignatureShortfall::SignedByUntrusted {
                identity: kept.signer.identity.clone(),
                issuer: Some(kept.signer.issuer.clone()),
            },
            (None, false) => SignatureShortfall::SignedWithUntrustedKey,
            (None, true) => SignatureShortfall::Unsigned,
        })
    }

    fn accepts(&self, algorithm: &str) -> bool {
        self.algorithms
            .as_ref()
            .is_none_or(|accepted| accepted.iter().any(|name| name == algorithm))
    }

    /// The fingerprint of each key declared here.
    pub fn fingerprints(&self) -> Vec<String> {
        self.keys
            .iter()
            .filter_map(|key| described(key).map(|description| description.fingerprint))
            .collect()
    }
}

/// `declared`, each once and in a fixed order, once every one is an algorithm Vauban verifies.
fn only_verified(declared: Vec<String>) -> Result<Vec<String>, UntrustworthyDeclaration> {
    if declared.is_empty() {
        return Err(UntrustworthyDeclaration::NoAlgorithm);
    }
    if let Some(unknown) = declared
        .iter()
        .find(|name| !VERIFIED_ALGORITHMS.contains(&name.as_str()))
    {
        return Err(UntrustworthyDeclaration::UnverifiedAlgorithm(
            unknown.clone(),
        ));
    }
    Ok(VERIFIED_ALGORITHMS
        .into_iter()
        .filter(|verified| declared.iter().any(|name| name == verified))
        .map(str::to_owned)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";
    const OTHER_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhyQCx0E9wQWSFI9ULGwy3BuRklnt\nIqozONbbdbqz11hlRJy9c7SG+hdcFl9jE9uE/dwtuwU2MqU9T/cN0YkWww==\n-----END PUBLIC KEY-----\n";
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

    fn proved(signer: Signer) -> KeptSigner {
        KeptSigner {
            signer,
            assurance: Assurance::InclusionProof,
            algorithms: Some(resting_on("ecdsa-p256", "ecdsa-p256")),
        }
    }

    fn promised(signer: Signer) -> KeptSigner {
        KeptSigner {
            assurance: Assurance::SignedPromise,
            ..proved(signer)
        }
    }

    fn resting_on(key: &str, log: &str) -> SignatureAlgorithms {
        SignatureAlgorithms {
            key: key.to_owned(),
            log: log.to_owned(),
        }
    }

    /// Signed by the release signer, resting on `algorithms`.
    fn released_with(algorithms: Option<SignatureAlgorithms>) -> KeptSigner {
        KeptSigner {
            algorithms,
            ..proved(release())
        }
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
            workflows: Vec::new(),
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            algorithms: None,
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

    fn trusting_the_workflow(workflow: &str) -> Result<TrustPolicy, UntrustworthyDeclaration> {
        TrustPolicy::none(repository()).declared(TrustDeclaration {
            signers: Vec::new(),
            workflows: vec![TrustedWorkflow {
                workflow: workflow.to_owned(),
                issuer: GITHUB.to_owned(),
            }],
            keys: Vec::new(),
            algorithms: None,
        })
    }

    const ANY_RELEASE: &str = "https://github.com/example/app/.github/workflows/release.yml";

    #[test]
    fn stands_an_artefact_a_trusted_workflow_signed_for_a_version_as_trusted_by_that_run() {
        let policy = trusting_the_workflow(ANY_RELEASE).expect("a trustworthy declaration");
        let run = Signer {
            identity: format!("{ANY_RELEASE}@refs/tags/v1.4.0"),
            issuer: GITHUB.to_owned(),
        };

        assert_eq!(
            policy.standing(&[proved(run.clone())], &[]),
            SignatureStanding::Trusted {
                identity: run.identity,
                issuer: run.issuer,
                is_promised_only: false,
            }
        );
    }

    #[test]
    fn stands_an_artefact_a_trusted_workflow_signed_for_a_branch_as_signed_by_untrusted() {
        let policy = trusting_the_workflow(ANY_RELEASE).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[proved(release())], &[]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GITHUB.to_owned()),
            })
        );
    }

    #[test]
    fn trusting_a_workflow_is_not_trusting_alike_a_policy_that_does_not() {
        let policy = trusting_the_workflow(ANY_RELEASE).expect("a trustworthy declaration");

        assert!(!policy.trusts_alike(&TrustPolicy::none(repository())));
    }

    #[test]
    fn refuses_a_workflow_naming_a_ref_or_no_https_address() {
        for workflow in [
            WORKFLOW,
            "https://github.com/example/app/.github/workflows/release.yml@",
            "http://github.com/example/app/.github/workflows/release.yml",
            "example/app/.github/workflows/release.yml",
            "https://",
        ] {
            assert_eq!(
                trusting_the_workflow(workflow),
                Err(UntrustworthyDeclaration::WorkflowWithARef),
                "{workflow}"
            );
        }
    }

    #[test]
    fn refuses_a_workflow_named_by_nothing_or_holding_a_null_character() {
        assert_eq!(
            (
                trusting_the_workflow(""),
                trusting_the_workflow("https://a\u{0}")
            ),
            (
                Err(UntrustworthyDeclaration::UnnamedSigner),
                Err(UntrustworthyDeclaration::NullInSigner)
            )
        );
    }

    fn accepting(algorithms: &[&str]) -> Result<TrustPolicy, UntrustworthyDeclaration> {
        TrustPolicy::none(repository()).declared(TrustDeclaration {
            signers: vec![release()],
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: Some(algorithms.iter().map(|name| (*name).to_owned()).collect()),
        })
    }

    #[test]
    fn accepts_only_the_algorithms_it_declares_each_once_whatever_their_order() {
        let policy =
            accepting(&["ed25519", "ecdsa-p384", "ed25519"]).expect("a trustworthy declaration");

        assert_eq!(
            policy.algorithms,
            Some(vec!["ecdsa-p384".to_owned(), "ed25519".to_owned()])
        );
    }

    #[test]
    fn withdrawing_an_algorithm_is_not_trusting_alike() {
        let all = accepting(&VERIFIED_ALGORITHMS).expect("a trustworthy declaration");
        let withdrawn = accepting(&VERIFIED_ALGORITHMS[1..]).expect("a trustworthy declaration");

        assert!(!withdrawn.trusts_alike(&all));
    }

    #[test]
    fn refuses_an_algorithm_vauban_does_not_verify_naming_it_and_those_it_does() {
        let refused = accepting(&["ed25519", "ml-dsa-65"]).expect_err("an unknown algorithm");

        assert_eq!(
            refused.to_string(),
            "`ml-dsa-65` is not an algorithm Vauban verifies: it verifies ecdsa-p256, ecdsa-p384, \
             ecdsa-p521, ed25519, rsa"
        );
    }

    #[test]
    fn refuses_to_accept_no_algorithm_at_all() {
        assert_eq!(accepting(&[]), Err(UntrustworthyDeclaration::NoAlgorithm));
    }

    fn shortfall(policy: &TrustPolicy, signed_by: &[KeptSigner]) -> Option<SignatureShortfall> {
        match policy.standing(signed_by, &[]) {
            SignatureStanding::Untrusted(shortfall) => Some(shortfall),
            SignatureStanding::Trusted { .. } | SignatureStanding::TrustedKey { .. } => None,
        }
    }

    #[test]
    fn a_trusted_signature_whose_key_s_algorithm_is_withdrawn_does_not_count_and_is_named() {
        let policy = accepting(&["ecdsa-p384"]).expect("a trustworthy declaration");
        let signed = released_with(Some(resting_on("ecdsa-p256", "ecdsa-p384")));

        assert_eq!(
            shortfall(&policy, &[signed]),
            Some(SignatureShortfall::AlgorithmNotAccepted {
                algorithm: "ecdsa-p256".to_owned(),
            })
        );
    }

    #[test]
    fn a_trusted_signature_whose_log_s_algorithm_is_withdrawn_does_not_count_and_is_named() {
        let policy = accepting(&["ecdsa-p384"]).expect("a trustworthy declaration");
        let signed = released_with(Some(resting_on("ecdsa-p384", "ecdsa-p256")));

        assert_eq!(
            shortfall(&policy, &[signed]),
            Some(SignatureShortfall::LogAlgorithmNotAccepted {
                algorithm: "ecdsa-p256".to_owned(),
            })
        );
    }

    #[test]
    fn a_second_trusted_signature_with_accepted_algorithms_counts_beside_a_withdrawn_one() {
        let policy = accepting(&["ecdsa-p384"]).expect("a trustworthy declaration");
        let withdrawn = released_with(Some(resting_on("ecdsa-p256", "ecdsa-p256")));
        let accepted = released_with(Some(resting_on("ecdsa-p384", "ecdsa-p384")));

        assert_eq!(shortfall(&policy, &[withdrawn, accepted]), None);
    }

    #[test]
    fn a_signature_whose_algorithms_are_not_read_yet_is_told_so_where_only_some_are_accepted() {
        let policy = accepting(&["ecdsa-p384"]).expect("a trustworthy declaration");
        let withdrawn = released_with(Some(resting_on("ecdsa-p256", "ecdsa-p256")));

        assert_eq!(
            shortfall(&policy, &[withdrawn, released_with(None)]),
            Some(SignatureShortfall::AlgorithmNotKnown)
        );
    }

    #[test]
    fn a_signature_whose_algorithms_are_not_read_yet_counts_where_every_one_is_accepted() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert_eq!(shortfall(&policy, &[released_with(None)]), None);
    }

    #[test]
    fn an_untrusted_signer_is_named_whatever_algorithms_are_accepted() {
        let policy = accepting(&["ecdsa-p384"]).expect("a trustworthy declaration");
        let stranger = Signer {
            identity: WORKFLOW.to_owned(),
            issuer: GOOGLE.to_owned(),
        };

        assert_eq!(
            shortfall(&policy, &[proved(stranger)]),
            Some(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GOOGLE.to_owned()),
            })
        );
    }

    #[test]
    fn a_signature_made_with_a_declared_key_of_a_withdrawn_algorithm_does_not_count() {
        let policy = TrustPolicy {
            algorithms: Some(vec!["ed25519".to_owned()]),
            ..declared(&[], &[KEY]).expect("a usable key")
        };

        assert_eq!(
            policy.standing(&[], &[checked(&[(KEY, true)])]),
            SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotAccepted {
                algorithm: "ecdsa-p256".to_owned(),
            })
        );
    }

    #[test]
    fn a_check_against_a_declared_key_of_a_withdrawn_algorithm_is_not_waited_for() {
        let policy = TrustPolicy {
            algorithms: Some(vec!["ed25519".to_owned()]),
            ..declared(&[], &[KEY]).expect("a usable key")
        };

        assert_eq!(
            policy.standing(&[], &[checked(&[])]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedWithUntrustedKey)
        );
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
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: None,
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
            policy.standing(&[proved(stranger), proved(release())], &[]),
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
            policy.standing(&[promised(release())], &[]),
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
            policy.standing(&[promised(release()), proved(release())], &[]),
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
            policy.standing(&[], &[]),
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
        );
    }

    #[test]
    fn stands_an_artefact_signed_only_by_signers_it_does_not_name_as_signed_by_untrusted() {
        let policy = declared(&[(WORKFLOW, GOOGLE)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[proved(release())], &[]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GITHUB.to_owned()),
            })
        );
    }

    fn checked(against: &[(&str, bool)]) -> KeyChecks {
        KeyChecks(
            against
                .iter()
                .map(|(key, is_verified)| (fingerprint(key), *is_verified))
                .collect(),
        )
    }

    fn fingerprint(key: &str) -> String {
        described(key).expect("a usable key").fingerprint
    }

    #[test]
    fn stands_an_artefact_signed_with_a_key_it_declares_as_trusted_by_that_key() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!(
            policy.standing(&[], &[checked(&[(KEY, true)])]),
            SignatureStanding::TrustedKey {
                fingerprint: fingerprint(KEY),
            }
        );
    }

    #[test]
    fn stands_an_artefact_signed_only_with_keys_it_does_not_declare_as_signed_with_an_untrusted_key()
     {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!(
            policy.standing(&[], &[checked(&[(KEY, false), (OTHER_KEY, true)])]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedWithUntrustedKey)
        );
    }

    #[test]
    fn stands_an_artefact_signed_with_a_key_not_yet_checked_against_one_it_declares_as_under_way() {
        let policy = declared(&[], &[KEY, OTHER_KEY]).expect("usable keys");

        assert_eq!(
            policy.standing(&[], &[checked(&[(KEY, false)])]),
            SignatureStanding::Untrusted(SignatureShortfall::CheckUnderWay)
        );
    }

    #[test]
    fn a_check_under_way_does_not_hold_back_a_key_already_verified() {
        let policy = declared(&[], &[KEY, OTHER_KEY]).expect("usable keys");

        assert_eq!(
            policy.standing(&[], &[checked(&[]), checked(&[(KEY, true)])]),
            SignatureStanding::TrustedKey {
                fingerprint: fingerprint(KEY),
            }
        );
    }

    #[test]
    fn prefers_a_trusted_signer_to_a_trusted_key() {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[KEY]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[proved(release())], &[checked(&[(KEY, true)])]),
            SignatureStanding::Trusted {
                identity: WORKFLOW.to_owned(),
                issuer: GITHUB.to_owned(),
                is_promised_only: false,
            }
        );
    }

    #[test]
    fn names_the_untrusted_signer_rather_than_an_untrusted_key() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!(
            policy.standing(&[proved(release())], &[checked(&[(KEY, false)])]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: WORKFLOW.to_owned(),
                issuer: Some(GITHUB.to_owned()),
            })
        );
    }

    #[test]
    fn stands_an_artefact_signed_with_a_key_where_no_key_is_declared_as_signed_with_an_untrusted_key()
     {
        let policy = declared(&[(WORKFLOW, GITHUB)], &[]).expect("a trustworthy declaration");

        assert_eq!(
            policy.standing(&[], &[checked(&[])]),
            SignatureStanding::Untrusted(SignatureShortfall::SignedWithUntrustedKey)
        );
    }

    #[test]
    fn stands_an_unsigned_artefact_where_it_trusts_keys_alone_as_unsigned() {
        let policy = declared(&[], &[KEY]).expect("a usable key");

        assert_eq!(
            policy.standing(&[], &[]),
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
        );
    }

    #[test]
    fn stands_an_artefact_signed_where_no_policy_was_declared_as_signed_by_untrusted() {
        assert_eq!(
            TrustPolicy::none(repository()).standing(&[proved(release())], &[]),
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
    fn refuses_more_keys_than_a_trust_declares_at_most() {
        let keys = vec![KEY; MOST_KEYS_TRUSTED + 1];

        assert_eq!(
            declared(&[], &keys),
            Err(UntrustworthyDeclaration::TooManyKeys)
        );
    }

    #[test]
    fn takes_as_many_keys_as_a_trust_declares_at_most() {
        let keys = vec![KEY; MOST_KEYS_TRUSTED];

        assert!(declared(&[], &keys).is_ok());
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
