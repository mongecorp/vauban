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
    /// Why no provenance the artefact carries counted for a refusal requiring one.
    pub provenance: Option<ProvenanceShortfall>,
}

/// Why no SLSA provenance vouched for an artefact as a rule requiring one asks, naming the
/// attestation that came closest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "shortfall", rename_all = "kebab-case")]
pub enum ProvenanceShortfall {
    /// Vauban reads provenance for images alone.
    NotReadForPackages,
    NoneAttached {
        /// Whether that is only because the artefact's upstream could not be asked for one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_upstream_to_ask: bool,
    },
    /// Its signature does not hold against the trusted root, or was never checked.
    Unverified { attestation: String, why: String },
    SignedByUntrusted {
        attestation: String,
        identity: String,
        issuer: String,
    },
    /// Vouched for by a trusted signer, yet naming another builder or source than required.
    BuiltElsewhere {
        attestation: String,
        builder: String,
        source: String,
        required_builder: Option<String>,
        required_source: Option<String>,
    },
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
            provenance: None,
        }
    }

    /// Whether a waiver can clear it: only a refusal naming a finding, since only findings are
    /// waived.
    pub fn is_waivable(&self) -> bool {
        self.advisory.is_some() && self.component.is_some()
    }

    /// What a client is told of a refusal for its signature, its provenance or its age, and what
    /// clears it, naming the repository that refused; none for another refusal.
    pub fn explanation(&self) -> Option<String> {
        let refusing = self
            .judged
            .as_ref()
            .map_or("the repository", |judged| judged.repository.as_str());
        if let Some(shortfall) = &self.signature {
            return Some(signature_explanation(shortfall, refusing));
        }
        if let Some(counted_from) = self.age_counted_from {
            return Some(age_explanation(counted_from, refusing));
        }
        self.provenance
            .as_ref()
            .map(|shortfall| provenance_explanation(shortfall, refusing))
    }
}

const NOT_A_VULNERABILITY: &str = "That is not a known vulnerability.";

fn age_explanation(counted_from: OffsetDateTime, refusing: &str) -> String {
    let date = counted_from.to_offset(UtcOffset::UTC).date();
    format!(
        "It is older than {refusing} allows: its age is counted from {date}. {NOT_A_VULNERABILITY} \
         Moving to a newer build clears it, as does {refusing}'s policy allowing an older one."
    )
}

fn signature_explanation(shortfall: &SignatureShortfall, trusting: &str) -> String {
    let not_a_vulnerability = NOT_A_VULNERABILITY;
    match shortfall {
        SignatureShortfall::Unsigned => format!(
            "It is unsigned. {trusting} serves only what a signer it trusts has signed. \
             {not_a_vulnerability} Signing this digest with an identity {trusting} trusts, \
             and pushing the signature, clears it."
        ),
        SignatureShortfall::UpstreamNotAsked => format!(
            "The registry it comes from could not be asked for its signatures. {trusting} serves \
             only what a signer it trusts has signed. {not_a_vulnerability} A signature {trusting} \
             trusts, pulled through {trusting}, clears it."
        ),
        SignatureShortfall::SignedByUntrusted { identity, issuer } => {
            let signer = match issuer {
                Some(issuer) => signer_issued_by(identity, issuer),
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
    }
}

fn provenance_explanation(shortfall: &ProvenanceShortfall, refusing: &str) -> String {
    let not_a_vulnerability = NOT_A_VULNERABILITY;
    let attach = format!(
        "Attaching a provenance, signed by a signer {refusing} trusts, that names the builder \
         and source required clears it."
    );
    match shortfall {
        ProvenanceShortfall::NotReadForPackages => format!(
            "Vauban reads provenance for images only, not for npm or Maven packages, so a rule \
             requiring one refuses every package in {refusing}. {not_a_vulnerability} Only \
             {refusing}'s policy no longer requiring provenance clears it."
        ),
        ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: true,
        } => format!(
            "The registry it comes from could not be asked whether an SLSA provenance is attached \
             to it. {refusing} serves only what a signer it trusts vouches was built as its policy \
             requires. {not_a_vulnerability} {attach}"
        ),
        ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
        } => format!(
            "No SLSA provenance is attached to it. {refusing} serves only what a signer it trusts \
             vouches was built as its policy requires. {not_a_vulnerability} {attach}"
        ),
        ProvenanceShortfall::Unverified { attestation, why } => format!(
            "Its provenance {} does not count: {}. {not_a_vulnerability} {attach}",
            printable(attestation),
            printable(why)
        ),
        ProvenanceShortfall::SignedByUntrusted {
            attestation,
            identity,
            issuer,
        } => format!(
            "Its provenance {} is signed by {}, a signer {refusing} does not trust, so what it \
             claims does not count. {not_a_vulnerability} {refusing}'s trust policy naming this \
             signer clears it, as does a provenance signed by a signer it trusts.",
            printable(attestation),
            signer_issued_by(identity, issuer)
        ),
        ProvenanceShortfall::BuiltElsewhere {
            attestation,
            builder,
            source,
            required_builder,
            required_source,
        } => {
            let required: Vec<String> = [
                required_builder
                    .as_ref()
                    .map(|builder| format!("the builder {}", printable(builder))),
                required_source
                    .as_ref()
                    .map(|source| format!("the source {}", printable(source))),
            ]
            .into_iter()
            .flatten()
            .collect();
            format!(
                "Its provenance {} says {} built it from {}, where {refusing} requires {}. \
                 {not_a_vulnerability} A build as required, its provenance signed by a signer \
                 {refusing} trusts, clears it.",
                printable(attestation),
                printable(builder),
                printable(source),
                required.join(" and ")
            )
        }
    }
}

fn signer_issued_by(identity: &str, issuer: &str) -> String {
    format!(
        "{}, identity issued by {}",
        printable(identity),
        printable(issuer)
    )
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

    const ATTESTATION: &str = "sha256:5555";

    fn refused_for_provenance(shortfall: ProvenanceShortfall) -> Denial {
        Denial {
            provenance: Some(shortfall),
            judged: Some(Judged {
                repository: "acme/releases".to_owned(),
                artefact: "sha256:aaaa".to_owned(),
                advisory_set: 1,
            }),
            ..Denial::mint(
                "built-by-ci".to_owned(),
                "alice".to_owned(),
                datetime!(2026-12-01 09:00 UTC),
            )
        }
    }

    #[test]
    fn explains_a_refusal_of_a_package_as_provenance_read_for_images_only() {
        assert_eq!(
            refused_for_provenance(ProvenanceShortfall::NotReadForPackages)
                .explanation()
                .as_deref(),
            Some(
                "Vauban reads provenance for images only, not for npm or Maven packages, so a rule \
                 requiring one refuses every package in acme/releases. That is not a known \
                 vulnerability. Only acme/releases's policy no longer requiring provenance clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_for_a_provenance_its_upstream_could_not_be_asked_for() {
        let explanation = refused_for_provenance(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: true,
        })
        .explanation()
        .expect("an explanation");
        assert!(explanation.starts_with(
            "The registry it comes from could not be asked whether an SLSA provenance is attached \
             to it."
        ));
    }

    #[test]
    fn keeps_a_missing_provenance_as_an_earlier_version_reads_it() {
        for is_upstream_to_ask in [false, true] {
            let shortfall = ProvenanceShortfall::NoneAttached { is_upstream_to_ask };
            let kept = serde_json::to_value(&shortfall).expect("a shortfall serialises");
            assert_eq!(kept["shortfall"], "none-attached");
        }
    }

    #[test]
    fn reads_a_missing_provenance_an_earlier_version_kept() {
        let kept = serde_json::json!({ "shortfall": "none-attached" });
        assert_eq!(
            serde_json::from_value::<ProvenanceShortfall>(kept).expect("a kept shortfall"),
            ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask: false
            }
        );
    }

    #[test]
    fn explains_a_refusal_for_a_signature_its_upstream_could_not_be_asked_for() {
        assert_eq!(
            refused_for(SignatureShortfall::UpstreamNotAsked)
                .explanation()
                .as_deref(),
            Some(
                "The registry it comes from could not be asked for its signatures. acme/releases-mirror \
                 serves only what a signer it trusts has signed. That is not a known \
                 vulnerability. A signature acme/releases-mirror trusts, pulled through acme/releases-mirror, \
                 clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_of_an_artefact_with_no_provenance_attached() {
        assert_eq!(
            refused_for_provenance(ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask: false,
            })
            .explanation()
            .as_deref(),
            Some(
                "No SLSA provenance is attached to it. acme/releases serves only what a signer it \
                 trusts vouches was built as its policy requires. That is not a known \
                 vulnerability. Attaching a provenance, signed by a signer acme/releases trusts, \
                 that names the builder and source required clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_naming_the_attestation_whose_signature_does_not_hold() {
        let shortfall = ProvenanceShortfall::Unverified {
            attestation: ATTESTATION.to_owned(),
            why: "it is about another artefact".to_owned(),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "Its provenance sha256:5555 does not count: it is about another artefact. That is \
                 not a known vulnerability. Attaching a provenance, signed by a signer \
                 acme/releases trusts, that names the builder and source required clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_naming_the_attestation_and_its_untrusted_signer() {
        let shortfall = ProvenanceShortfall::SignedByUntrusted {
            attestation: ATTESTATION.to_owned(),
            identity: "ci@example.com".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "Its provenance sha256:5555 is signed by ci@example.com, identity issued by \
                 https://accounts.google.com, a signer acme/releases does not trust, so what it \
                 claims does not count. That is not a known vulnerability. acme/releases's trust \
                 policy naming this signer clears it, as does a provenance signed by a signer it \
                 trusts."
            )
        );
    }

    #[test]
    fn explains_a_refusal_naming_the_attestation_what_it_claims_and_what_is_required() {
        let shortfall = ProvenanceShortfall::BuiltElsewhere {
            attestation: ATTESTATION.to_owned(),
            builder: "https://ci.example/runner".to_owned(),
            source: "git+https://git.example/fork@refs/heads/main".to_owned(),
            required_builder: Some("https://ci.example/runner".to_owned()),
            required_source: Some("git+https://git.example/app@refs/heads/main".to_owned()),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "Its provenance sha256:5555 says https://ci.example/runner built it from \
                 git+https://git.example/fork@refs/heads/main, where acme/releases requires the \
                 builder https://ci.example/runner and the source \
                 git+https://git.example/app@refs/heads/main. That is not a known vulnerability. \
                 A build as required, its provenance signed by a signer acme/releases trusts, \
                 clears it."
            )
        );
    }

    #[test]
    fn escapes_what_a_provenance_claims_beyond_printable_text() {
        let shortfall = ProvenanceShortfall::BuiltElsewhere {
            attestation: ATTESTATION.to_owned(),
            builder: "https://ci.example/runner\nForged: line".to_owned(),
            source: "git+https://git.example/app".to_owned(),
            required_builder: Some("https://ci.example/other".to_owned()),
            required_source: None,
        };

        let explanation = refused_for_provenance(shortfall)
            .explanation()
            .unwrap_or_default();

        assert!(
            explanation.contains("runner\\nForged: line") && !explanation.contains('\n'),
            "{explanation}"
        );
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
