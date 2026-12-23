use time::OffsetDateTime;
use uuid::Uuid;

use vauban_provenance::contract::SignatureShortfall;

use super::Severity;

/// A refusal's permanent address, minted by Vauban and never borrowed from a decision.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DenialRef(String);

impl DenialRef {
    fn mint() -> Self {
        Self(format!("dn_{}", Uuid::now_v7().simple()))
    }

    pub fn from_kept(reference: String) -> Self {
        Self(reference)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why something may not pass: the rule that fired, who set it when, and the finding behind it
/// where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub reference: DenialRef,
    pub rule: String,
    pub rule_author: String,
    pub rule_modified_at: OffsetDateTime,
    pub advisory: Option<String>,
    pub component: Option<String>,
    pub path: Option<String>,
    /// The authority of the repository the refusal was made in: who may read it. `None`
    /// for a denial kept before it was recorded.
    pub authority: Option<Uuid>,
    /// `None` for a denial kept before it was recorded.
    pub judged: Option<Judged>,
    pub severity: Option<Severity>,
    /// The version that fixes the finding behind it, as known when it was judged.
    pub fixed_version: Option<String>,
    /// Why no signature of the artefact was trusted, for a refusal requiring one.
    pub signature: Option<SignatureShortfall>,
}

/// What a refusal was judged on: an artefact, for a repository, against one advisory set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub repository: String,
    pub artefact: String,
    pub advisory_set: i64,
}

impl Denial {
    pub fn mint(rule: String, rule_author: String, rule_modified_at: OffsetDateTime) -> Self {
        Self {
            reference: DenialRef::mint(),
            rule,
            rule_author,
            rule_modified_at,
            advisory: None,
            component: None,
            path: None,
            authority: None,
            judged: None,
            severity: None,
            fixed_version: None,
            signature: None,
        }
    }

    /// Whether a waiver can clear it: only a refusal naming a finding, since only findings are
    /// waived.
    pub fn is_waivable(&self) -> bool {
        self.advisory.is_some() && self.component.is_some()
    }

    /// What a client is told of a refusal for its signature, and what clears it; none for another
    /// refusal.
    pub fn explanation(&self) -> Option<String> {
        let repository = self
            .judged
            .as_ref()
            .map_or("the repository", |judged| judged.repository.as_str());
        let why = match self.signature.as_ref()? {
            SignatureShortfall::Unsigned => format!(
                "It is unsigned. {repository} serves only what a signer it trusts has signed. \
                 Signing this digest with an identity {repository} trusts, and pushing the \
                 signature, clears it."
            ),
            SignatureShortfall::SignedByUntrusted { signer } => format!(
                "It is signed only by {signer}, a signer {repository} does not trust. Signing \
                 this digest with an identity {repository} trusts clears it, as does \
                 {repository}'s trust policy naming this signer."
            ),
            SignatureShortfall::KeysNotVerified => format!(
                "{repository} trusts keys alone, and a signature made with a key is not verified \
                 yet."
            ),
        };
        Some(format!("{why} That is not a known vulnerability."))
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn refused_for(shortfall: SignatureShortfall) -> Denial {
        Denial {
            signature: Some(shortfall),
            judged: Some(Judged {
                repository: "released/app".to_owned(),
                artefact: "sha256:aaaa".to_owned(),
                advisory_set: 1,
            }),
            ..Denial::mint(
                "signed".to_owned(),
                "alice".to_owned(),
                datetime!(2026-12-01 09:00 UTC),
            )
        }
    }

    #[test]
    fn explains_an_unsigned_refusal_and_what_clears_it() {
        assert_eq!(
            refused_for(SignatureShortfall::Unsigned)
                .explanation()
                .as_deref(),
            Some(
                "It is unsigned. released/app serves only what a signer it trusts has signed. \
                 Signing this digest with an identity released/app trusts, and pushing the \
                 signature, clears it. That is not a known vulnerability."
            )
        );
    }

    #[test]
    fn explains_a_refusal_signed_only_by_an_untrusted_signer_and_what_clears_it() {
        let shortfall = SignatureShortfall::SignedByUntrusted {
            signer: "ci@example.com".to_owned(),
        };

        assert_eq!(
            refused_for(shortfall).explanation().as_deref(),
            Some(
                "It is signed only by ci@example.com, a signer released/app does not trust. \
                 Signing this digest with an identity released/app trusts clears it, as does \
                 released/app's trust policy naming this signer. That is not a known \
                 vulnerability."
            )
        );
    }

    #[test]
    fn explains_a_refusal_where_keys_alone_are_trusted_with_no_remedy() {
        assert_eq!(
            refused_for(SignatureShortfall::KeysNotVerified)
                .explanation()
                .as_deref(),
            Some(
                "released/app trusts keys alone, and a signature made with a key is not \
                 verified yet. That is not a known vulnerability."
            )
        );
    }

    #[test]
    fn explains_no_refusal_but_one_for_a_signature() {
        let denial = Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        );

        assert_eq!(denial.explanation(), None);
    }
}
