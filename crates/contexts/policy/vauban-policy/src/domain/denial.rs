use time::{OffsetDateTime, UtcOffset};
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
    /// The declared repository whose trust judged its signatures, by name, where it is known.
    pub trusted_by: Option<String>,
    /// When the artefact's age is counted from, for a refusal for its age.
    pub age_counted_from: Option<OffsetDateTime>,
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
            trusted_by: None,
            age_counted_from: None,
        }
    }

    /// Whether a waiver can clear it: only a refusal naming a finding, since only findings are
    /// waived.
    pub fn is_waivable(&self) -> bool {
        self.advisory.is_some() && self.component.is_some()
    }

    /// What a client is told of a refusal for its signature or its age, and what clears it, naming
    /// the repository that refused; none for another refusal.
    pub fn explanation(&self) -> Option<String> {
        let refusing = self
            .judged
            .as_ref()
            .map_or("the repository", |judged| judged.repository.as_str());
        let not_a_vulnerability = "That is not a known vulnerability.";
        if let Some(counted_from) = self.age_counted_from {
            let date = counted_from.to_offset(UtcOffset::UTC).date();
            return Some(format!(
                "It is older than {refusing} allows: its age is counted from {date}. \
                 {not_a_vulnerability} Moving to a newer build clears it, as does {refusing}'s \
                 policy allowing an older one."
            ));
        }
        let trusting = refusing;
        Some(match self.signature.as_ref()? {
            SignatureShortfall::Unsigned => format!(
                "It is unsigned. {trusting} serves only what a signer it trusts has signed. \
                 {not_a_vulnerability} Signing this digest with an identity {trusting} trusts, \
                 and pushing the signature, clears it."
            ),
            SignatureShortfall::SignedByUntrusted { identity, issuer } => {
                let signer = match issuer {
                    Some(issuer) => {
                        format!(
                            "{}, identity issued by {}",
                            printable(identity),
                            printable(issuer)
                        )
                    }
                    None => printable(identity),
                };
                format!(
                    "It is signed only by {signer}, a signer {trusting} does not trust. \
                     {not_a_vulnerability} Signing this digest with an identity {trusting} \
                     trusts clears it, as does {trusting}'s trust policy naming this signer."
                )
            }
            SignatureShortfall::SignedWithUntrustedKey => format!(
                "It is signed only with a key {trusting} does not trust. {not_a_vulnerability} \
                 Signing this digest with a key or identity {trusting} trusts clears it, as does \
                 {trusting}'s trust policy naming this key."
            ),
            SignatureShortfall::CheckUnderWay => format!(
                "{trusting} has just declared a key, and checking this digest's signatures \
                 against it is still under way. {not_a_vulnerability} Retry shortly."
            ),
            SignatureShortfall::KeysNotVerified => format!(
                "{trusting} trusts public keys alone, and Vauban does not verify a signature \
                 made with a key yet. {not_a_vulnerability} Only {trusting}'s trust policy naming \
                 a signer clears it."
            ),
        })
    }
}

/// `text` with every control character, and every one that turns the direction text reads in,
/// escaped, so a name a certificate carries cannot break or disguise the line it is told in.
fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() || is_bidirectional_control(character) {
                character.escape_default().collect()
            } else {
                character.to_string()
            }
        })
        .collect()
}

fn is_bidirectional_control(character: char) -> bool {
    matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn refused_for(shortfall: SignatureShortfall) -> Denial {
        Denial {
            signature: Some(shortfall),
            trusted_by: Some("acme/releases".to_owned()),
            judged: Some(Judged {
                repository: "acme/releases-mirror".to_owned(),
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

    fn signed_by(identity: &str) -> SignatureShortfall {
        SignatureShortfall::SignedByUntrusted {
            identity: identity.to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        }
    }

    #[test]
    fn explains_an_unsigned_refusal_and_what_clears_it() {
        assert_eq!(
            refused_for(SignatureShortfall::Unsigned)
                .explanation()
                .as_deref(),
            Some(
                "It is unsigned. acme/releases-mirror serves only what a signer it trusts has signed. \
                 That is not a known vulnerability. Signing this digest with an identity \
                 acme/releases-mirror trusts, and pushing the signature, clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_signed_only_by_an_untrusted_signer_naming_its_issuer() {
        assert_eq!(
            refused_for(signed_by("ci@example.com"))
                .explanation()
                .as_deref(),
            Some(
                "It is signed only by ci@example.com, identity issued by \
                 https://accounts.google.com, a signer acme/releases-mirror does not trust. That is not \
                 a known vulnerability. Signing this digest with an identity acme/releases-mirror \
                 trusts clears it, as does acme/releases-mirror's trust policy naming this signer."
            )
        );
    }

    #[test]
    fn explains_a_refusal_kept_without_its_signer_s_issuer_by_the_identity_alone() {
        let shortfall = SignatureShortfall::SignedByUntrusted {
            identity: "ci@example.com".to_owned(),
            issuer: None,
        };

        assert_eq!(
            refused_for(shortfall).explanation().as_deref(),
            Some(
                "It is signed only by ci@example.com, a signer acme/releases-mirror does not \
                 trust. That is not a known vulnerability. Signing this digest with an identity \
                 acme/releases-mirror trusts clears it, as does acme/releases-mirror's trust \
                 policy naming this signer."
            )
        );
    }

    #[test]
    fn explains_a_refusal_where_public_keys_alone_are_trusted_as_a_wait_on_vauban() {
        assert_eq!(
            refused_for(SignatureShortfall::KeysNotVerified)
                .explanation()
                .as_deref(),
            Some(
                "acme/releases-mirror trusts public keys alone, and Vauban does not verify a signature \
                 made with a key yet. That is not a known vulnerability. Only acme/releases-mirror's \
                 trust policy naming a signer clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_signed_only_with_an_untrusted_key_and_what_clears_it() {
        assert_eq!(
            refused_for(SignatureShortfall::SignedWithUntrustedKey)
                .explanation()
                .as_deref(),
            Some(
                "It is signed only with a key acme/releases-mirror does not trust. That is not a \
                 known vulnerability. Signing this digest with a key or identity \
                 acme/releases-mirror trusts clears it, as does acme/releases-mirror's trust \
                 policy naming this key."
            )
        );
    }

    #[test]
    fn explains_a_refusal_while_a_declared_key_is_still_being_checked_as_a_retry() {
        assert_eq!(
            refused_for(SignatureShortfall::CheckUnderWay)
                .explanation()
                .as_deref(),
            Some(
                "acme/releases-mirror has just declared a key, and checking this digest's \
                 signatures against it is still under way. That is not a known vulnerability. \
                 Retry shortly."
            )
        );
    }

    #[test]
    fn names_the_repository_that_refused_never_the_one_above_whose_trust_judged_it() {
        let explanation = refused_for(SignatureShortfall::Unsigned)
            .explanation()
            .unwrap_or_default();

        assert!(
            explanation.contains("acme/releases-mirror serves")
                && !explanation.contains("acme/releases "),
            "{explanation}"
        );
    }

    #[test]
    fn escapes_what_a_signer_s_identity_holds_beyond_printable_text() {
        let explanation = refused_for(signed_by("ci@example.com\nForged: line"))
            .explanation()
            .unwrap_or_default();

        assert!(
            explanation.contains("ci@example.com\\nForged: line") && !explanation.contains('\n'),
            "{explanation}"
        );
    }

    #[test]
    fn escapes_what_turns_the_direction_a_signer_s_identity_reads_in() {
        let explanation = refused_for(signed_by("ci\u{202e}moc.elpmaxe@"))
            .explanation()
            .unwrap_or_default();

        assert!(
            explanation.contains("ci\\u{202e}moc.elpmaxe@") && !explanation.contains('\u{202e}'),
            "{explanation}"
        );
    }

    #[test]
    fn tells_a_refusal_for_age_the_date_it_is_counted_from() {
        let denial = Denial {
            signature: None,
            age_counted_from: Some(datetime!(2026-11-01 23:30 -02:00)),
            ..refused_for(SignatureShortfall::Unsigned)
        };

        assert_eq!(
            denial.explanation().as_deref(),
            Some(
                "It is older than acme/releases-mirror allows: its age is counted from 2026-11-02. \
                 That is not a known vulnerability. Moving to a newer build clears it, as does \
                 acme/releases-mirror's policy allowing an older one."
            )
        );
    }

    #[test]
    fn explains_no_refusal_but_one_for_a_signature_or_an_age() {
        let denial = Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        );

        assert_eq!(denial.explanation(), None);
    }
}
