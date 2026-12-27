use time::{OffsetDateTime, UtcOffset};
use uuid::Uuid;

use vauban_intel::contract::BaseScore;
use vauban_provenance::contract::{SignatureShortfall, algorithm_said};

use super::{Rule, Severity, SupplyStanding};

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
    /// Whether the source of the finding states its severity; `None` for a refusal naming no
    /// finding, or one kept before it was recorded.
    pub is_severity_stated: Option<bool>,
    /// Whether the source of the finding states its CVSS base score; `None` for a refusal by
    /// another rule than a score rule, or one kept before it was recorded.
    pub is_score_stated: Option<bool>,
    /// Whether the version of the finding's component could be compared with the advisory's range;
    /// `None` for a refusal naming no finding, or one kept before it was recorded.
    pub is_version_compared: Option<bool>,
    pub score: Option<BaseScore>,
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
    /// The kind of rule that refused; `None` for a denial kept before it was recorded.
    pub kind: Option<RefusalKind>,
    /// Why a component's licence refused it, for a refusal by a licence rule; `None` for one kept
    /// before it was recorded.
    pub licence: Option<LicenceShortfall>,
    /// The signed SBOM standing in for a composition Vauban could not read, where one did.
    pub supplied: Option<SupplyStanding>,
}

/// Why a licence rule refused a component.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "shortfall", rename_all = "kebab-case")]
pub enum LicenceShortfall {
    /// Its licence, as read, is one the policy does not allow.
    NotAllowed { expression: String },
    /// Its licence could not be determined, or not read as an expression.
    Undetermined,
}

/// The kind of rule a refusal comes from, which says what to look at to clear it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    Finding,
    Licence,
    Composition,
    /// The components of an artefact of a type nothing composes.
    Components,
    /// The artefact's own age.
    Age,
    /// How old the advisory data it was judged against was.
    AdvisoryData,
    Signature,
    Provenance,
}

impl RefusalKind {
    pub fn of(rule: &Rule) -> Self {
        match rule {
            Rule::SeverityThreshold { .. }
            | Rule::ScoreThreshold { .. }
            | Rule::FixAvailable { .. } => Self::Finding,
            Rule::LicenceAllow { .. } | Rule::LicenceDeny { .. } | Rule::UndeterminedLicence => {
                Self::Licence
            }
            Rule::CompositionQuality { .. } => Self::Composition,
            Rule::ComponentsKnown => Self::Components,
            Rule::ArtefactStaleness { .. } => Self::Age,
            Rule::AdvisoryDataStaleness { .. } => Self::AdvisoryData,
            Rule::SignatureRequired => Self::Signature,
            Rule::ProvenanceRequired { .. } => Self::Provenance,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Licence => "licence",
            Self::Composition => "composition",
            Self::Components => "components",
            Self::Age => "age",
            Self::AdvisoryData => "advisory-data",
            Self::Signature => "signature",
            Self::Provenance => "provenance",
        }
    }

    /// As `as_str` spells it; none for a spelling of no kind.
    pub fn from_kept(kept: &str) -> Option<Self> {
        [
            Self::Finding,
            Self::Licence,
            Self::Composition,
            Self::Components,
            Self::Age,
            Self::AdvisoryData,
            Self::Signature,
            Self::Provenance,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == kept)
    }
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
        #[serde(default)]
        required_builder: Option<String>,
        #[serde(default)]
        required_source: Option<String>,
    },
    /// Its signature does not hold against the trusted root, was never checked, or rests on an
    /// algorithm the repository does not accept.
    Unverified {
        attestation: String,
        why: String,
        /// Whether that is only because the signature's algorithm is not read yet.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_yet_to_read: bool,
        #[serde(default)]
        required_builder: Option<String>,
        #[serde(default)]
        required_source: Option<String>,
    },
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
            is_severity_stated: None,
            is_score_stated: None,
            is_version_compared: None,
            score: None,
            fixed_version: None,
            signature: None,
            trusted_by: None,
            age_counted_from: None,
            provenance: None,
            kind: None,
            licence: None,
            supplied: None,
        }
    }

    /// The kind of rule that refused: as recorded, or, for a denial kept before, as what it holds
    /// tells; none when it tells nothing.
    pub fn refusal_kind(&self) -> Option<RefusalKind> {
        self.kind.or_else(|| {
            if self.advisory.is_some() {
                Some(RefusalKind::Finding)
            } else if self.signature.is_some() {
                Some(RefusalKind::Signature)
            } else if self.provenance.is_some() {
                Some(RefusalKind::Provenance)
            } else if self.age_counted_from.is_some() {
                Some(RefusalKind::Age)
            } else if self.component.is_some() {
                Some(RefusalKind::Licence)
            } else {
                None
            }
        })
    }

    /// Whether a signature or a provenance attached to the artefact could clear it.
    pub fn is_cleared_by_an_attachment(&self) -> bool {
        let is_unread = self.provenance == Some(ProvenanceShortfall::NotReadForPackages);
        self.signature.is_some() || (self.provenance.is_some() && !is_unread)
    }

    /// Whether reading a signature, a provenance or an SBOM could clear it.
    pub fn is_cleared_by_what_is_read(&self) -> bool {
        matches!(
            self.refusal_kind(),
            Some(
                RefusalKind::Signature
                    | RefusalKind::Provenance
                    | RefusalKind::Composition
                    | RefusalKind::Components
            )
        )
    }

    /// Whether it is refused only for what is not read yet: what its upstream could not be asked
    /// for, or the algorithm of a signature.
    pub fn is_awaiting_what_is_not_read(&self) -> bool {
        let is_provenance_yet_to_read = matches!(
            self.provenance,
            Some(
                ProvenanceShortfall::NoneAttached {
                    is_upstream_to_ask: true,
                    ..
                } | ProvenanceShortfall::Unverified {
                    is_yet_to_read: true,
                    ..
                }
            )
        );
        is_provenance_yet_to_read
            || matches!(
                self.signature,
                Some(SignatureShortfall::UpstreamNotAsked | SignatureShortfall::AlgorithmNotKnown)
            )
    }

    /// Whether a waiver can clear it: only a refusal naming a finding, since only findings are
    /// waived.
    pub fn is_waivable(&self) -> bool {
        self.advisory.is_some() && self.component.is_some()
    }

    /// What a client is told of a refusal for its signature, its provenance, its age or a
    /// component's licence, and what clears it, naming the repository that refused; or the
    /// advisory behind it and its score, where it states one; none for another refusal.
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
        if let Some(shortfall) = &self.provenance {
            return Some(provenance_explanation(shortfall, refusing));
        }
        if let Some(SupplyStanding::LicencesUnstated(supplied)) = &self.supplied {
            match self.refusal_kind() {
                Some(RefusalKind::Composition) => {
                    return Some(licences_unstated_explanation(&supplied.sbom, refusing));
                }
                Some(RefusalKind::Components) => {
                    return Some(components_unlicensed_explanation(&supplied.sbom, refusing));
                }
                _ => {}
            }
        }
        if self.refusal_kind() == Some(RefusalKind::Components) {
            return Some(components_explanation(refusing));
        }
        if self.is_version_compared == Some(false) {
            return self.uncompared_explanation(refusing);
        }
        if self.is_severity_stated == Some(false) {
            return Some(format!(
                "Its source states no severity, and {refusing}'s policy counts it as critical."
            ));
        }
        if self.is_score_stated == Some(false) {
            return Some(format!(
                "Its source states no CVSS base score, and {refusing}'s policy counts it as 10.0."
            ));
        }
        if self.refusal_kind() == Some(RefusalKind::Licence) {
            let component = self.component.as_deref()?;
            return Some(licence_explanation(
                self.licence.as_ref(),
                component,
                refusing,
            ));
        }
        let (advisory, score) = (self.advisory.as_deref()?, self.score?);
        Some(format!(
            "It is affected by {}, whose CVSS base score is {score}.",
            printable(advisory)
        ))
    }
}

impl Denial {
    /// What a client is told of a finding whose version could not be compared: that it may be
    /// affected, and how the advisory was weighed.
    fn uncompared_explanation(&self, refusing: &str) -> Option<String> {
        let (component, advisory) = (self.component.as_deref()?, self.advisory.as_deref()?);
        let may_be_affected = format!(
            "The version of {} could not be compared with {}, so it may be affected.",
            printable(component),
            printable(advisory)
        );
        let weighed = match (self.is_severity_stated, self.is_score_stated, self.score) {
            (Some(false), _, _) => format!(
                " The advisory states no severity, and {refusing}'s policy counts it as critical."
            ),
            (_, Some(false), _) => format!(
                " The advisory states no CVSS base score, and {refusing}'s policy counts it as 10.0."
            ),
            (_, _, Some(score)) => format!(" The advisory's CVSS base score is {score}."),
            _ => String::new(),
        };
        Some(may_be_affected + &weighed)
    }
}

const NOT_A_VULNERABILITY: &str = "That is not a known vulnerability.";

fn licence_explanation(
    shortfall: Option<&LicenceShortfall>,
    component: &str,
    refusing: &str,
) -> String {
    let component = printable(component);
    let not_allowed_clears = format!(
        "{NOT_A_VULNERABILITY} Replacing {component} with one under a licence {refusing} allows \
         clears it, as does {refusing}'s policy allowing this licence."
    );
    match shortfall {
        Some(LicenceShortfall::NotAllowed { expression }) => format!(
            "{component} is licensed under {}, which {refusing}'s policy does not allow. \
             {not_allowed_clears}",
            printable(expression)
        ),
        Some(LicenceShortfall::Undetermined) => format!(
            "Vauban could not determine the licence of {component}, and {refusing}'s policy \
             refuses what it cannot tell. {NOT_A_VULNERABILITY} A version of {component} that \
             declares its licence clears it, as does {refusing}'s policy accepting an \
             undetermined licence."
        ),
        None => format!(
            "{component} was refused by {refusing}'s policy on licences. {NOT_A_VULNERABILITY} \
             If its licence is not allowed, replacing {component} with one under a licence \
             {refusing} allows clears it, as does {refusing}'s policy allowing that licence. If \
             its licence could not be determined, a version that declares it clears it, as does \
             {refusing}'s policy accepting an undetermined licence."
        ),
    }
}

fn licences_unstated_explanation(sbom: &str, refusing: &str) -> String {
    format!(
        "Vauban could not read what it holds. The SBOM {sbom} was supplied for it and signed by a \
         signer {refusing} trusts, but it states no licences here, and a licence rule of \
         {refusing}'s policy applies, so it does not stand in. {NOT_A_VULNERABILITY} A build \
         whose packages Vauban reads clears it, as does {refusing}'s policy judging no licence."
    )
}

fn components_explanation(refusing: &str) -> String {
    format!(
        "Vauban does not know its components: it reads none in an artefact of this type. \
         {NOT_A_VULNERABILITY} An SBOM of it, pushed as its referrer and signed by a signer \
         {refusing} trusts, clears it unless a licence rule applies there; so does {refusing}'s \
         policy disabling this rule."
    )
}

fn components_unlicensed_explanation(sbom: &str, refusing: &str) -> String {
    format!(
        "Vauban does not know its components: it reads none in an artefact of this type. The SBOM \
         {sbom} was supplied for it and signed by a signer {refusing} trusts, but it states no \
         licences here, and a licence rule of {refusing}'s policy applies, so it does not stand \
         in. {NOT_A_VULNERABILITY} {refusing}'s policy clears it by judging no licence, or by \
         disabling this rule."
    )
}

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
             {not_a_vulnerability} Signing this digest with an identity or a key {trusting} \
             trusts, and pushing the signature, clears it."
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
                 {not_a_vulnerability} Signing this digest with an identity or a key \
                 {trusting} trusts clears it, as does {trusting}'s trust policy naming this \
                 signer."
            )
        }
        SignatureShortfall::SignedWithUntrustedKey => format!(
            "It is signed only with a key {trusting} does not trust. {not_a_vulnerability} \
             Signing this digest with an identity or a key {trusting} trusts clears it, as does \
             {trusting}'s trust policy naming this key."
        ),
        SignatureShortfall::CheckUnderWay => format!(
            "{trusting} has just declared a key, and checking this digest's signatures \
             against it is still under way. {not_a_vulnerability} Retry shortly."
        ),
        SignatureShortfall::AlgorithmNotAccepted { algorithm } => {
            let algorithm = algorithm_said(algorithm);
            format!(
                "It is signed with {algorithm}, which {trusting} does not accept. \
                 {not_a_vulnerability} Signing this digest again with an algorithm {trusting} \
                 accepts clears it. So does {trusting}'s trust policy accepting {algorithm}."
            )
        }
        SignatureShortfall::LogAlgorithmNotAccepted { algorithm } => {
            let algorithm = algorithm_said(algorithm);
            format!(
                "The log that recorded its signature signs with {algorithm}, which {trusting} does \
                 not accept. {not_a_vulnerability} Signing this digest with a key {trusting} trusts \
                 clears it, as does {trusting}'s trust policy accepting {algorithm}."
            )
        }
        SignatureShortfall::AlgorithmNotKnown => format!(
            "Which algorithm its signature was made with is not read yet. {not_a_vulnerability} \
             Vauban reads it within a day of its upgrade; pull it again then. Signing this digest \
             again with an algorithm {trusting} accepts clears it at once."
        ),
        SignatureShortfall::KeysNotVerified => format!(
            "It was refused when Vauban did not verify signatures made with a key. \
             {not_a_vulnerability} Vauban does now: pull it again."
        ),
    }
}

fn provenance_explanation(shortfall: &ProvenanceShortfall, refusing: &str) -> String {
    let not_a_vulnerability = NOT_A_VULNERABILITY;
    match shortfall {
        ProvenanceShortfall::NotReadForPackages => format!(
            "Vauban does not read provenance for this kind of artefact, so a rule requiring one \
             refuses it. {not_a_vulnerability} Only {refusing}'s policy no longer requiring \
             provenance clears it."
        ),
        ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask,
            required_builder,
            required_source,
        } => {
            let built = built_as_required(required_builder.as_deref(), required_source.as_deref());
            let clears = if built.is_empty() { "" } else { "," };
            let wanting = if *is_upstream_to_ask {
                "The registry it comes from could not be asked for its provenance."
            } else {
                "No provenance is attached to it."
            };
            format!(
                "{wanting} {not_a_vulnerability} Attaching a provenance \
                 signed by a signer {refusing} trusts{built}{clears} clears it."
            )
        }
        ProvenanceShortfall::Unverified {
            why,
            required_builder,
            required_source,
            ..
        } => format!(
            "Its provenance does not verify. {} {not_a_vulnerability} Attaching one that \
             verifies, signed by a signer {refusing} trusts{}, clears it.",
            as_a_sentence(&printable(why)),
            built_as_required(required_builder.as_deref(), required_source.as_deref())
        ),
        ProvenanceShortfall::SignedByUntrusted {
            identity, issuer, ..
        } => format!(
            "Its provenance is signed only by {}, a signer {refusing} does not trust. \
             {not_a_vulnerability} Attaching one signed by a signer {refusing} trusts clears it, \
             as does {refusing}'s trust policy naming this signer.",
            signer_issued_by(identity, issuer)
        ),
        ProvenanceShortfall::BuiltElsewhere {
            builder,
            source,
            required_builder,
            required_source,
            ..
        } => {
            let required = requirement(required_builder.as_deref(), required_source.as_deref());
            format!(
                "Its provenance names the builder {} and the source {}, where {refusing} requires \
                 {}. {not_a_vulnerability} Building it where {refusing} requires, and attaching \
                 that provenance, clears it.",
                printable(builder),
                printable(source),
                required
            )
        }
    }
}

/// The builder and the source a rule requires, whichever it names.
fn requirement(builder: Option<&str>, source: Option<&str>) -> String {
    match (builder, source) {
        (Some(builder), Some(source)) => format!(
            "the builder {} and the source {}",
            printable(builder),
            printable(source)
        ),
        (Some(builder), None) => format!("the builder {}", printable(builder)),
        (None, Some(source)) => format!("the source {}", printable(source)),
        (None, None) => String::new(),
    }
}

/// What a provenance must name to clear a refusal, as a clause: built by the builder required,
/// from the source required; empty when the rule requires neither.
fn built_as_required(builder: Option<&str>, source: Option<&str>) -> String {
    match (builder, source) {
        (Some(builder), Some(source)) => {
            format!(
                ", built by {} from {}",
                printable(builder),
                printable(source)
            )
        }
        (Some(builder), None) => format!(", built by {}", printable(builder)),
        (None, Some(source)) => format!(", built from {}", printable(source)),
        (None, None) => String::new(),
    }
}

/// `why`, begun with a capital and ended with a full stop, as a denial's page and its explanation
/// both say it.
pub(crate) fn as_a_sentence(why: &str) -> String {
    let mut letters = why.chars();
    let begun: String = letters
        .next()
        .map(|first| first.to_uppercase().collect())
        .unwrap_or_default();
    let ended = if why.ends_with('.') { "" } else { "." };
    format!("{begun}{}{ended}", letters.as_str())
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
    fn explains_a_refusal_of_a_kind_of_artefact_whose_provenance_is_never_read() {
        assert_eq!(
            refused_for_provenance(ProvenanceShortfall::NotReadForPackages)
                .explanation()
                .as_deref(),
            Some(
                "Vauban does not read provenance for this kind of artefact, so a rule requiring \
                 one refuses it. That is not a known vulnerability. Only acme/releases's policy \
                 no longer requiring provenance clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_for_a_provenance_its_upstream_could_not_be_asked_for() {
        let shortfall = ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: true,
            required_builder: None,
            required_source: Some("git+https://git.example/app".to_owned()),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "The registry it comes from could not be asked for its provenance. That is not a \
                 known vulnerability. Attaching a provenance signed by a signer acme/releases \
                 trusts, built from git+https://git.example/app, clears it."
            )
        );
    }

    #[test]
    fn is_cleared_by_an_attachment_where_a_signature_or_a_provenance_is_wanting() {
        assert!(refused_for(SignatureShortfall::Unsigned).is_cleared_by_an_attachment());
        let shortfall = ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: None,
            required_source: None,
        };
        assert!(refused_for_provenance(shortfall).is_cleared_by_an_attachment());
    }

    #[test]
    fn is_not_cleared_by_an_attachment_where_none_would_be_read_or_asked_for() {
        let unread = refused_for_provenance(ProvenanceShortfall::NotReadForPackages);
        let by_another_rule = Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        );
        assert!(!unread.is_cleared_by_an_attachment());
        assert!(!by_another_rule.is_cleared_by_an_attachment());
    }

    #[test]
    fn keeps_a_missing_provenance_as_an_earlier_version_reads_it() {
        for is_upstream_to_ask in [false, true] {
            let shortfall = ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask,
                required_builder: None,
                required_source: None,
            };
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
                is_upstream_to_ask: false,
                required_builder: None,
                required_source: None,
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
    fn explains_an_algorithm_not_accepted_naming_it_and_that_signing_again_clears_it() {
        let shortfall = SignatureShortfall::AlgorithmNotAccepted {
            algorithm: "ecdsa-p256".to_owned(),
        };

        assert_eq!(
            refused_for(shortfall).explanation().as_deref(),
            Some(
                "It is signed with ECDSA P-256, which acme/releases-mirror does not accept. That \
                 is not a known vulnerability. Signing this digest again with an algorithm \
                 acme/releases-mirror accepts clears it. So does acme/releases-mirror's trust \
                 policy accepting ECDSA P-256."
            )
        );
    }

    #[test]
    fn explains_a_log_s_algorithm_not_accepted_offering_a_trusted_key() {
        let shortfall = SignatureShortfall::LogAlgorithmNotAccepted {
            algorithm: "ecdsa-p256".to_owned(),
        };

        assert_eq!(
            refused_for(shortfall).explanation().as_deref(),
            Some(
                "The log that recorded its signature signs with ECDSA P-256, which \
                 acme/releases-mirror does not accept. That is not a known vulnerability. \
                 Signing this digest with a key acme/releases-mirror trusts clears it, as does \
                 acme/releases-mirror's trust policy accepting ECDSA P-256."
            )
        );
    }

    #[test]
    fn explains_that_an_algorithm_not_read_yet_is_read_after_the_upgrade() {
        assert_eq!(
            refused_for(SignatureShortfall::AlgorithmNotKnown)
                .explanation()
                .as_deref(),
            Some(
                "Which algorithm its signature was made with is not read yet. That is not a known \
                 vulnerability. Vauban reads it within a day of its upgrade; pull it again then. \
                 Signing this digest again with an algorithm acme/releases-mirror accepts clears \
                 it at once."
            )
        );
    }

    #[test]
    fn explains_a_refusal_of_an_artefact_with_no_provenance_attached() {
        let shortfall = ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: None,
            required_source: None,
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "No provenance is attached to it. That is not a known vulnerability. Attaching a \
                 provenance signed by a signer acme/releases trusts clears it."
            )
        );
    }

    #[test]
    fn names_the_builder_and_source_required_in_what_clears_a_refusal_for_no_provenance() {
        let shortfall = ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: Some("https://ci.example/runner".to_owned()),
            required_source: Some("git+https://git.example/app".to_owned()),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "No provenance is attached to it. That is not a known vulnerability. Attaching a \
                 provenance signed by a signer acme/releases trusts, built by \
                 https://ci.example/runner from git+https://git.example/app, clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_for_provenance_that_does_not_verify_saying_why_in_a_sentence() {
        let shortfall = ProvenanceShortfall::Unverified {
            is_yet_to_read: false,
            attestation: ATTESTATION.to_owned(),
            why: "it is about another artefact".to_owned(),
            required_builder: None,
            required_source: Some("git+https://git.example/app".to_owned()),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "Its provenance does not verify. It is about another artefact. That is not a \
                 known vulnerability. Attaching one that verifies, signed by a signer \
                 acme/releases trusts, built from git+https://git.example/app, clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_naming_the_untrusted_signer_of_the_provenance() {
        let shortfall = ProvenanceShortfall::SignedByUntrusted {
            attestation: ATTESTATION.to_owned(),
            identity: "ci@example.com".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
        };

        assert_eq!(
            refused_for_provenance(shortfall).explanation().as_deref(),
            Some(
                "Its provenance is signed only by ci@example.com, identity issued by \
                 https://accounts.google.com, a signer acme/releases does not trust. That is not \
                 a known vulnerability. Attaching one signed by a signer acme/releases trusts \
                 clears it, as does acme/releases's trust policy naming this signer."
            )
        );
    }

    #[test]
    fn explains_a_refusal_naming_what_the_provenance_claims_and_what_is_required() {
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
                "Its provenance names the builder https://ci.example/runner and the source \
                 git+https://git.example/fork@refs/heads/main, where acme/releases requires the \
                 builder https://ci.example/runner and the source \
                 git+https://git.example/app@refs/heads/main. That is not a known vulnerability. Building it where acme/releases requires, and \
                 attaching that provenance, clears it."
            )
        );
    }

    #[test]
    fn explains_a_refusal_requiring_a_source_alone_by_that_source() {
        let shortfall = ProvenanceShortfall::BuiltElsewhere {
            attestation: ATTESTATION.to_owned(),
            builder: "https://ci.example/runner".to_owned(),
            source: "git+https://git.example/fork".to_owned(),
            required_builder: None,
            required_source: Some("git+https://git.example/app".to_owned()),
        };

        let explanation = refused_for_provenance(shortfall)
            .explanation()
            .unwrap_or_default();

        assert!(
            explanation
                .contains("where acme/releases requires the source git+https://git.example/app."),
            "{explanation}"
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
                 That is not a known vulnerability. Signing this digest with an identity or a key \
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
                 a known vulnerability. Signing this digest with an identity or a key \
                 acme/releases-mirror trusts clears it, as does acme/releases-mirror's trust policy \
                 naming this signer."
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
                 trust. That is not a known vulnerability. Signing this digest with an identity or a \
                 key acme/releases-mirror trusts clears it, as does acme/releases-mirror's trust \
                 policy naming this signer."
            )
        );
    }

    #[test]
    fn explains_a_refusal_an_earlier_version_made_for_want_of_key_verification_as_a_pull_again() {
        assert_eq!(
            refused_for(SignatureShortfall::KeysNotVerified)
                .explanation()
                .as_deref(),
            Some(
                "It was refused when Vauban did not verify signatures made with a key. That is \
                 not a known vulnerability. Vauban does now: pull it again."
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
                 known vulnerability. Signing this digest with an identity or a key \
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

    const LEFT_PAD: &str = "pkg:npm/left-pad@1.3.0";

    fn refused_for_licence(licence: Option<LicenceShortfall>) -> Denial {
        Denial {
            component: Some(LEFT_PAD.to_owned()),
            path: Some("/app/node_modules/left-pad/package.json".to_owned()),
            licence,
            kind: Some(RefusalKind::Licence),
            judged: Some(Judged {
                repository: "acme/releases".to_owned(),
                artefact: "sha256:aaaa".to_owned(),
                advisory_set: 1,
            }),
            ..Denial::mint(
                "licences".to_owned(),
                "alice".to_owned(),
                datetime!(2026-12-01 09:00 UTC),
            )
        }
    }

    /// A component named beyond printable text, as an advisory's identifier may be.
    const BEYOND_PRINTABLE: &str = "pkg:npm/left\u{1f}pad\u{202e}@1.3.0";

    fn refused_for_licence_of(component: &str, licence: Option<LicenceShortfall>) -> Denial {
        Denial {
            component: Some(component.to_owned()),
            ..refused_for_licence(licence)
        }
    }

    fn is_written_as_an_advisory_is(explanation: Option<String>) -> bool {
        let explanation = explanation.expect("a refusal for a licence is explained");
        explanation.contains("pkg:npm/left\\u{1f}pad\\u{202e}@1.3.0")
            && !explanation.contains(['\u{1f}', '\u{202e}'])
    }

    #[test]
    fn writes_a_component_whose_licence_is_not_allowed_as_an_advisory_is_written() {
        let shortfall = LicenceShortfall::NotAllowed {
            expression: "GPL-3.0-only".to_owned(),
        };

        let explanation = refused_for_licence_of(BEYOND_PRINTABLE, Some(shortfall)).explanation();

        assert!(is_written_as_an_advisory_is(explanation));
    }

    #[test]
    fn writes_a_component_whose_licence_is_undetermined_as_an_advisory_is_written() {
        let shortfall = LicenceShortfall::Undetermined;

        let explanation = refused_for_licence_of(BEYOND_PRINTABLE, Some(shortfall)).explanation();

        assert!(is_written_as_an_advisory_is(explanation));
    }

    #[test]
    fn writes_a_component_refused_on_licences_for_no_kept_shortfall_as_an_advisory_is() {
        let explanation = refused_for_licence_of(BEYOND_PRINTABLE, None).explanation();

        assert!(is_written_as_an_advisory_is(explanation));
    }

    #[test]
    fn writes_a_licence_expression_not_allowed_as_an_advisory_is_written() {
        let shortfall = LicenceShortfall::NotAllowed {
            expression: "GPL\u{1f}3.0\u{202e}-only".to_owned(),
        };

        let explanation = refused_for_licence(Some(shortfall)).explanation();

        let explanation = explanation.expect("a refusal for a licence is explained");
        assert!(
            explanation.contains("GPL\\u{1f}3.0\\u{202e}-only")
                && !explanation.contains(['\u{1f}', '\u{202e}']),
            "{explanation}"
        );
    }

    #[test]
    fn explains_a_refusal_for_a_licence_the_policy_does_not_allow_naming_it() {
        let shortfall = LicenceShortfall::NotAllowed {
            expression: "GPL-3.0-only".to_owned(),
        };
        assert_eq!(
            refused_for_licence(Some(shortfall))
                .explanation()
                .as_deref(),
            Some(
                "pkg:npm/left-pad@1.3.0 is licensed under GPL-3.0-only, which acme/releases's \
                 policy does not allow. That is not a known vulnerability. Replacing \
                 pkg:npm/left-pad@1.3.0 with one under a licence acme/releases allows clears it, \
                 as does acme/releases's policy allowing this licence."
            )
        );
    }

    #[test]
    fn explains_a_refusal_for_a_licence_that_could_not_be_determined() {
        assert_eq!(
            refused_for_licence(Some(LicenceShortfall::Undetermined))
                .explanation()
                .as_deref(),
            Some(
                "Vauban could not determine the licence of pkg:npm/left-pad@1.3.0, and \
                 acme/releases's policy refuses what it cannot tell. That is not a known \
                 vulnerability. A version of pkg:npm/left-pad@1.3.0 that declares its licence \
                 clears it, as does acme/releases's policy accepting an undetermined licence."
            )
        );
    }

    #[test]
    fn explains_a_licence_refusal_kept_before_its_shortfall_by_both_remedies() {
        assert_eq!(
            refused_for_licence(None).explanation().as_deref(),
            Some(
                "pkg:npm/left-pad@1.3.0 was refused by acme/releases's policy on licences. That \
                 is not a known vulnerability. If its licence is not allowed, replacing \
                 pkg:npm/left-pad@1.3.0 with one under a licence acme/releases allows clears it, \
                 as does acme/releases's policy allowing that licence. If its licence could not \
                 be determined, a version that declares it clears it, as does acme/releases's \
                 policy accepting an undetermined licence."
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

    fn refused_for_a_finding(is_severity_stated: Option<bool>) -> Denial {
        Denial {
            advisory: Some("CVE-2026-1234".to_owned()),
            component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
            severity: Some(Severity::Critical),
            is_severity_stated,
            kind: Some(RefusalKind::Finding),
            ..refused_for_licence(None)
        }
    }

    #[test]
    fn explains_a_refusal_for_a_finding_whose_source_states_no_severity_as_counted_critical() {
        assert_eq!(
            refused_for_a_finding(Some(false)).explanation().as_deref(),
            Some(
                "Its source states no severity, and acme/releases's policy counts it as critical."
            )
        );
    }

    #[test]
    fn explains_nothing_of_a_refusal_for_a_finding_whose_source_states_its_severity() {
        assert_eq!(refused_for_a_finding(Some(true)).explanation(), None);
    }

    #[test]
    fn explains_nothing_of_a_refusal_for_a_finding_kept_before_it_said_whether_severity_was_stated()
    {
        assert_eq!(refused_for_a_finding(None).explanation(), None);
    }

    fn refused_by_a_score_rule(is_score_stated: Option<bool>) -> Denial {
        Denial {
            is_score_stated,
            ..refused_for_a_finding(None)
        }
    }

    #[test]
    fn explains_a_refusal_by_a_score_rule_whose_source_states_no_score_as_counted_highest() {
        assert_eq!(
            refused_by_a_score_rule(Some(false))
                .explanation()
                .as_deref(),
            Some(
                "Its source states no CVSS base score, and acme/releases's policy counts it as \
                 10.0."
            )
        );
    }

    #[test]
    fn explains_nothing_of_a_refusal_by_a_score_rule_kept_before_it_said_whether_a_score_was_stated()
     {
        assert_eq!(refused_by_a_score_rule(None).explanation(), None);
    }

    fn refused_uncompared(is_severity_stated: Option<bool>, score: Option<f64>) -> Denial {
        Denial {
            is_version_compared: Some(false),
            score: score.and_then(BaseScore::new),
            ..refused_for_a_finding(is_severity_stated)
        }
    }

    #[test]
    fn explains_that_a_version_that_could_not_be_compared_may_be_affected() {
        assert_eq!(
            refused_uncompared(Some(true), None)
                .explanation()
                .as_deref(),
            Some(
                "The version of pkg:deb/debian/openssl@3.0.1 could not be compared with \
                 CVE-2026-1234, so it may be affected."
            )
        );
    }

    #[test]
    fn writes_an_uncompared_component_s_name_as_an_advisory_s_is() {
        let denial = Denial {
            component: Some("pkg:npm/left\npad@1.3.0".to_owned()),
            ..refused_uncompared(Some(true), None)
        };
        assert_eq!(
            denial.explanation().as_deref(),
            Some(
                "The version of pkg:npm/left\\npad@1.3.0 could not be compared with \
                 CVE-2026-1234, so it may be affected."
            )
        );
    }

    #[test]
    fn never_says_a_version_that_could_not_be_compared_is_affected_by_a_scored_advisory() {
        assert_eq!(
            refused_uncompared(None, Some(9.8)).explanation().as_deref(),
            Some(
                "The version of pkg:deb/debian/openssl@3.0.1 could not be compared with \
                 CVE-2026-1234, so it may be affected. The advisory's CVSS base score is 9.8."
            )
        );
    }

    #[test]
    fn explains_an_uncompared_version_and_a_severity_not_stated_together() {
        assert_eq!(
            refused_uncompared(Some(false), None)
                .explanation()
                .as_deref(),
            Some(
                "The version of pkg:deb/debian/openssl@3.0.1 could not be compared with \
                 CVE-2026-1234, so it may be affected. The advisory states no severity, and \
                 acme/releases's policy counts it as critical."
            )
        );
    }

    #[test]
    fn explains_an_uncompared_version_and_a_score_not_stated_together() {
        let denial = Denial {
            is_score_stated: Some(false),
            ..refused_uncompared(None, None)
        };
        assert_eq!(
            denial.explanation().as_deref(),
            Some(
                "The version of pkg:deb/debian/openssl@3.0.1 could not be compared with \
                 CVE-2026-1234, so it may be affected. The advisory states no CVSS base score, \
                 and acme/releases's policy counts it as 10.0."
            )
        );
    }

    fn kept_before_its_kind() -> Denial {
        Denial::mint(
            "a-rule".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )
    }

    #[test]
    fn every_kind_reads_back_as_itself_from_how_it_is_kept() {
        let kinds = [
            RefusalKind::Finding,
            RefusalKind::Licence,
            RefusalKind::Composition,
            RefusalKind::Components,
            RefusalKind::Age,
            RefusalKind::AdvisoryData,
            RefusalKind::Signature,
            RefusalKind::Provenance,
        ];

        assert_eq!(
            kinds.map(|kind| RefusalKind::from_kept(kind.as_str())),
            kinds.map(Some)
        );
    }

    #[test]
    fn a_denial_kept_before_its_kind_naming_an_advisory_is_of_the_finding_kind() {
        let denial = Denial {
            advisory: Some("CVE-2026-1234".to_owned()),
            component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Finding));
    }

    #[test]
    fn a_denial_kept_before_its_kind_naming_a_component_alone_is_of_the_licence_kind() {
        let denial = Denial {
            component: Some("pkg:npm/left-pad@1.3.0".to_owned()),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Licence));
    }

    #[test]
    fn a_denial_kept_before_its_kind_naming_a_signature_shortfall_is_of_the_signature_kind() {
        let denial = Denial {
            signature: Some(SignatureShortfall::Unsigned),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Signature));
    }

    #[test]
    fn a_denial_kept_before_its_kind_naming_a_provenance_shortfall_is_of_the_provenance_kind() {
        let denial = Denial {
            provenance: Some(ProvenanceShortfall::NotReadForPackages),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Provenance));
    }

    #[test]
    fn a_denial_kept_before_its_kind_naming_when_its_age_is_counted_from_is_of_the_age_kind() {
        let denial = Denial {
            age_counted_from: Some(datetime!(2026-11-01 00:00 UTC)),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Age));
    }

    #[test]
    fn a_denial_kept_before_its_kind_that_tells_nothing_has_no_kind() {
        assert_eq!(kept_before_its_kind().refusal_kind(), None);
    }

    #[test]
    fn the_kind_recorded_is_the_kind_whatever_the_denial_holds() {
        let denial = Denial {
            kind: Some(RefusalKind::Composition),
            component: Some("pkg:npm/left-pad@1.3.0".to_owned()),
            ..kept_before_its_kind()
        };

        assert_eq!(denial.refusal_kind(), Some(RefusalKind::Composition));
    }
}
