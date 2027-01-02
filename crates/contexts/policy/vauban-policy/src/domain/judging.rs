use spdx::Expression;
use time::{Duration, OffsetDateTime};
use vauban_composition::contract::{CompositionQuality, Licence, Occurrence};
use vauban_intel::contract::Scoring;
use vauban_provenance::contract::{
    AttachedProvenance, AttestationStanding, ProvenanceRead, SignatureShortfall, SignatureStanding,
};

use super::{
    ArtefactFacts, AuthoredRule, Decision, Denial, Finding, Judged, LicenceShortfall, Policy,
    ProvenanceShortfall, RefusalKind, Rule, SupplyStanding, UnevaluableReason, Verdict, VerdictKey,
};

impl Policy {
    /// The first rule that fires, in policy order, is the one the denial names.
    pub fn judge(&self, key: VerdictKey, facts: &ArtefactFacts, now: OffsetDateTime) -> Verdict {
        let judged = Judged {
            repository: key.repository.clone(),
            artefact: key.artefact_digest.clone(),
            advisory_set: key.advisory_set_version,
        };
        self.decide(facts, judged, now).under(key)
    }

    /// The same judgement, its denial naming what was `judged`, with no key to keep it under.
    pub fn decide(&self, facts: &ArtefactFacts, judged: Judged, now: OffsetDateTime) -> Decision {
        if let Some((fired, cause)) = self
            .rules()
            .iter()
            .find_map(|rule| cause(&rule.rule, facts, now).map(|cause| (rule, cause)))
        {
            return Decision::NonCompliant(Box::new(Denial {
                authority: Some(facts.authority),
                judged: Some(judged),
                supplied: facts.supplied.clone(),
                ..denial_naming(fired, cause)
            }));
        }
        if matches!(facts.composition, CompositionQuality::Unknown { .. })
            && facts.supplied.is_none()
        {
            return Decision::Unevaluable(UnevaluableReason::CompositionUnknown);
        }
        Decision::Compliant
    }

    /// The kind of each rule refusing the artefact, in policy order.
    pub fn refusing(&self, facts: &ArtefactFacts, now: OffsetDateTime) -> Vec<RefusalKind> {
        self.rules()
            .iter()
            .filter(|authored| cause(&authored.rule, facts, now).is_some())
            .map(|authored| RefusalKind::of(&authored.rule))
            .collect()
    }

    /// The index whose provenance the artefact was judged on, where that was not its own: for the
    /// first rule it falls short of, or, where it falls short of none, the first it meets that way.
    pub fn provenance_index(&self, facts: &ArtefactFacts) -> Option<String> {
        let judged: Vec<ProvenanceJudged> = self
            .rules()
            .iter()
            .filter_map(|authored| provenance_judged(&authored.rule, facts))
            .collect();
        match judged.iter().find(|judged| judged.shortfall.is_some()) {
            Some(short) => short.index.clone(),
            None => judged.into_iter().find_map(|judged| judged.index),
        }
    }
}

/// What made a rule fire: a finding, a component where it was found, a signature, a provenance, an
/// age and when it is counted from, or the artefact as a whole.
enum Cause<'a> {
    Finding(&'a Finding),
    Licence(&'a Occurrence, LicenceShortfall),
    Signature(SignatureShortfall, Option<String>),
    Age(OffsetDateTime),
    Provenance(ProvenanceShortfall, Option<String>),
    Artefact,
}

/// Whether a refusal by `rule` keeps the finding's severity: a score rule keeps only one its source
/// states, since it does not weigh one counted as critical.
fn is_severity_kept(rule: &Rule, finding: &Finding) -> bool {
    finding.is_severity_stated || !matches!(rule, Rule::ScoreThreshold { .. })
}

/// Whether the rule weighs a finding by its severity, which is counted as critical where unstated.
fn compares_severity(rule: &Rule) -> bool {
    matches!(
        rule,
        Rule::SeverityThreshold { .. } | Rule::FixAvailable { .. }
    )
}

fn denial_naming(fired: &AuthoredRule, cause: Cause) -> Denial {
    let denial = Denial {
        kind: Some(RefusalKind::of(&fired.rule)),
        ..Denial::mint(fired.id.clone(), fired.author.clone(), fired.modified_at)
    };
    match cause {
        Cause::Finding(finding) => Denial {
            advisory: Some(finding.advisory.clone()),
            component: Some(finding.component.clone()),
            path: (!finding.path.is_empty()).then(|| finding.path.clone()),
            severity: is_severity_kept(&fired.rule, finding).then_some(finding.severity),
            is_severity_stated: compares_severity(&fired.rule)
                .then_some(finding.is_severity_stated),
            is_score_stated: matches!(fired.rule, Rule::ScoreThreshold { .. })
                .then(|| matches!(finding.scoring, Scoring::Stated(_))),
            is_version_compared: Some(finding.is_version_compared),
            score: finding.scoring.stated(),
            fixed_version: finding.fixed_version.clone(),
            ..denial
        },
        Cause::Licence(occurrence, shortfall) => Denial {
            component: Some(occurrence.component.purl.clone()),
            path: Some(occurrence.path.clone()),
            licence: Some(shortfall),
            ..denial
        },
        Cause::Signature(shortfall, trusted_by) => Denial {
            signature: Some(shortfall),
            trusted_by,
            ..denial
        },
        Cause::Age(counted_from) => Denial {
            age_counted_from: Some(counted_from),
            ..denial
        },
        Cause::Provenance(shortfall, trusted_by) => Denial {
            provenance: Some(shortfall),
            trusted_by,
            ..denial
        },
        Cause::Artefact => denial,
    }
}

fn cause<'a>(rule: &Rule, facts: &'a ArtefactFacts, now: OffsetDateTime) -> Option<Cause<'a>> {
    match rule {
        Rule::SeverityThreshold { minimum } => refusable(facts, now)
            .find(|finding| finding.severity >= *minimum)
            .map(Cause::Finding),
        Rule::ScoreThreshold { minimum } => refusable(facts, now)
            .find(|finding| {
                finding
                    .score_as_stated()
                    .is_some_and(|score| score.value() >= *minimum)
            })
            .map(Cause::Finding),
        Rule::FixAvailable { minimum } => refusable(facts, now)
            .find(|finding| finding.fixed_version.is_some() && finding.severity >= *minimum)
            .map(Cause::Finding),
        Rule::LicenceAllow { licences } => licensed_against(facts, |expression| {
            !expression.evaluate(|required| is_listed(licences, required))
        }),
        Rule::LicenceDeny { licences } => licensed_against(facts, |expression| {
            !expression.evaluate(|required| !is_listed(licences, required))
        }),
        Rule::UndeterminedLicence => facts
            .occurrences
            .iter()
            .find(|occurrence| readable(&occurrence.component.licence).is_none())
            .map(|occurrence| Cause::Licence(occurrence, LicenceShortfall::Undetermined)),
        Rule::SignatureRequired => match &facts.signature {
            SignatureStanding::Trusted { .. } | SignatureStanding::TrustedKey { .. } => None,
            SignatureStanding::Untrusted(shortfall) => Some(Cause::Signature(
                shortfall.clone(),
                facts.trusted_by.clone(),
            )),
        },
        Rule::ArtefactStaleness { maximum_age_days } => (now - facts.aged_from
            > Duration::days(i64::from(*maximum_age_days)))
        .then_some(Cause::Age(facts.aged_from)),
        Rule::ProvenanceRequired { .. } => provenance_judged(rule, facts)?
            .shortfall
            .map(|shortfall| Cause::Provenance(shortfall, facts.trusted_by.clone())),
        rule => fires_on_the_artefact(rule, facts, now).then_some(Cause::Artefact),
    }
}

/// What `rule` judged of the artefact's provenance; none where it requires none.
fn provenance_judged(rule: &Rule, facts: &ArtefactFacts) -> Option<ProvenanceJudged> {
    let Rule::ProvenanceRequired { builder, source } = rule else {
        return None;
    };
    let required = RequiredProvenance {
        builder: builder.as_deref(),
        source: source.as_deref(),
    };
    Some(required.judged(facts))
}

/// What a rule requiring a provenance judged an artefact by: why none counts, if none does, and the
/// index it is attached to, where that is not the artefact itself.
struct ProvenanceJudged {
    shortfall: Option<ProvenanceShortfall>,
    index: Option<String>,
}

/// The builder and the source a rule requires of one same provenance, whichever it names.
#[derive(Clone, Copy)]
struct RequiredProvenance<'a> {
    builder: Option<&'a str>,
    source: Option<&'a str>,
}

impl RequiredProvenance<'_> {
    fn is_named_by(&self, provenance: &AttachedProvenance) -> bool {
        self.builder
            .is_none_or(|builder| builder == provenance.builder)
            && self.source.is_none_or(|source| source == provenance.source)
    }

    /// The first provenance a trusted signer vouches for naming what is required, the artefact's own
    /// before an index's; else the first naming it whose algorithm is not read yet; else the
    /// artefact's own shortfall; else, where it has none, that of the closest of its indexes.
    fn judged(&self, facts: &ArtefactFacts) -> ProvenanceJudged {
        let carried = carried(facts);
        let vouching = carried.iter().find(|(_, provenance)| {
            matches!(provenance.standing, AttestationStanding::Trusted { .. })
                && self.is_named_by(provenance)
        });
        if let Some((index, _)) = vouching {
            return ProvenanceJudged {
                shortfall: None,
                index: index.map(str::to_owned),
            };
        }
        let awaited = carried
            .iter()
            .find(|(_, provenance)| is_yet_to_read(provenance) && self.is_named_by(provenance));
        let closest_of_indexes = || {
            carried
                .iter()
                .min_by_key(|(_, provenance)| distance(provenance))
                .filter(|_| facts.provenance == ProvenanceRead::Attached(Vec::new()))
        };
        if let Some((index, provenance)) = awaited.or_else(closest_of_indexes) {
            return ProvenanceJudged {
                shortfall: Some(self.shortfall_of(provenance)),
                index: index.map(str::to_owned),
            };
        }
        ProvenanceJudged {
            shortfall: Some(self.own_shortfall(&facts.provenance)),
            index: None,
        }
    }

    /// Why nothing of what was `read` for the artefact itself counts, naming what came closest.
    fn own_shortfall(&self, read: &ProvenanceRead) -> ProvenanceShortfall {
        if *read == ProvenanceRead::NotReadForPackages {
            return ProvenanceShortfall::NotReadForPackages;
        }
        match attached(read).iter().min_by_key(|own| distance(own)) {
            Some(closest) => self.shortfall_of(closest),
            None => ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask: *read == ProvenanceRead::UpstreamNotAsked,
                required_builder: self.builder.map(str::to_owned),
                required_source: self.source.map(str::to_owned),
            },
        }
    }

    fn shortfall_of(&self, closest: &AttachedProvenance) -> ProvenanceShortfall {
        let attestation = closest.attestation_digest.clone();
        let required_builder = self.builder.map(str::to_owned);
        let required_source = self.source.map(str::to_owned);
        match &closest.standing {
            AttestationStanding::Trusted { .. } => ProvenanceShortfall::BuiltElsewhere {
                attestation,
                builder: closest.builder.clone(),
                source: closest.source.clone(),
                required_builder,
                required_source,
            },
            AttestationStanding::SignedByUntrusted { identity, issuer } => {
                ProvenanceShortfall::SignedByUntrusted {
                    attestation,
                    identity: identity.clone(),
                    issuer: issuer.clone(),
                }
            }
            AttestationStanding::Unverified(why) => ProvenanceShortfall::Unverified {
                attestation,
                why: why.clone(),
                is_yet_to_read: false,
                required_builder,
                required_source,
            },
            AttestationStanding::Unaccepted {
                why,
                is_yet_to_read,
            } => ProvenanceShortfall::Unverified {
                attestation,
                why: why.clone(),
                is_yet_to_read: *is_yet_to_read,
                required_builder,
                required_source,
            },
        }
    }
}

/// Each provenance that may count for an artefact, its own first, then those of the indexes listing
/// it, each with its index.
fn carried(facts: &ArtefactFacts) -> Vec<(Option<&str>, &AttachedProvenance)> {
    let own = attached(&facts.provenance).iter().map(|own| (None, own));
    let of_indexes = facts.index_provenances.iter().flat_map(|listing| {
        let attached = attached(&listing.provenance).iter();
        attached.map(|provenance| (Some(listing.index.as_str()), provenance))
    });
    own.chain(of_indexes).collect()
}

fn attached(read: &ProvenanceRead) -> &[AttachedProvenance] {
    match read {
        ProvenanceRead::Attached(attached) => attached,
        ProvenanceRead::NotReadForPackages | ProvenanceRead::UpstreamNotAsked => &[],
    }
}

fn is_yet_to_read(provenance: &AttachedProvenance) -> bool {
    matches!(
        provenance.standing,
        AttestationStanding::Unaccepted {
            is_yet_to_read: true,
            ..
        }
    )
}

/// How far a provenance is from counting: vouched for, then by an algorithm not accepted, then
/// signed by an untrusted signer, then unverified.
fn distance(provenance: &AttachedProvenance) -> u8 {
    match provenance.standing {
        AttestationStanding::Trusted { .. } => 0,
        AttestationStanding::Unaccepted { .. } => 1,
        AttestationStanding::SignedByUntrusted { .. } => 2,
        AttestationStanding::Unverified(_) => 3,
    }
}

fn fires_on_the_artefact(rule: &Rule, facts: &ArtefactFacts, now: OffsetDateTime) -> bool {
    match rule {
        Rule::CompositionQuality {
            refuses_partial,
            accepts_signed_supply,
        } => match (&facts.composition, &facts.supplied) {
            _ if !facts.is_composed => false,
            (CompositionQuality::Complete, _) => false,
            (CompositionQuality::Partial { .. }, _) => *refuses_partial,
            (CompositionQuality::Unknown { .. }, Some(SupplyStanding::JudgedOn(supplied)))
                if *accepts_signed_supply =>
            {
                supplied.uncompared > 0 && *refuses_partial
            }
            (CompositionQuality::Unknown { .. }, _) => true,
        },
        Rule::ComponentsKnown => {
            !facts.is_composed && !matches!(facts.supplied, Some(SupplyStanding::JudgedOn(_)))
        }
        Rule::AdvisoryDataStaleness { maximum_age_hours } => {
            now - facts.advisories_refreshed_at > Duration::hours(i64::from(*maximum_age_hours))
        }
        Rule::SignatureRequired
        | Rule::ArtefactStaleness { .. }
        | Rule::ProvenanceRequired { .. }
        | Rule::SeverityThreshold { .. }
        | Rule::ScoreThreshold { .. }
        | Rule::FixAvailable { .. }
        | Rule::LicenceAllow { .. }
        | Rule::LicenceDeny { .. }
        | Rule::UndeterminedLicence => false,
    }
}

/// The first occurrence whose licence policy can read and `refuses`; one it cannot read is
/// undetermined, for that rule alone to judge.
fn licensed_against<'a>(
    facts: &'a ArtefactFacts,
    refuses: impl Fn(&Expression) -> bool,
) -> Option<Cause<'a>> {
    facts.occurrences.iter().find_map(|occurrence| {
        let Licence::Expression(text) = &occurrence.component.licence else {
            return None;
        };
        let expression = Expression::parse(text).ok()?;
        refuses(&expression).then(|| {
            let expression = kept_expression(text);
            Cause::Licence(occurrence, LicenceShortfall::NotAllowed { expression })
        })
    })
}

/// The most of a licence expression a denial keeps, in characters.
pub const LONGEST_EXPRESSION_KEPT: usize = 200;

/// A licence expression as a denial keeps it: on one line, its white space collapsed, and cut
/// after [`LONGEST_EXPRESSION_KEPT`] characters, an ellipsis marking the cut.
fn kept_expression(text: &str) -> String {
    let collapsed = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(char::is_control, "");
    if collapsed.chars().count() <= LONGEST_EXPRESSION_KEPT {
        return collapsed;
    }
    let mut kept: String = collapsed.chars().take(LONGEST_EXPRESSION_KEPT).collect();
    kept.push('…');
    kept
}

fn readable(licence: &Licence) -> Option<Expression> {
    match licence {
        Licence::Expression(text) => Expression::parse(text).ok(),
        Licence::Undetermined => None,
    }
}

fn is_listed(licences: &[String], required: &spdx::LicenseReq) -> bool {
    licences.contains(&required.to_string())
}

/// The findings that may refuse: those of a vulnerability that no live waiver covers. A waiver
/// suppresses a finding's effect, never the finding.
fn refusable(facts: &ArtefactFacts, now: OffsetDateTime) -> impl Iterator<Item = &Finding> + '_ {
    facts.findings.iter().filter(move |finding| {
        !finding.is_informational
            && !facts.waivers.iter().any(|waiver| {
                waiver.covers(
                    &facts.artefact,
                    &facts.repository,
                    facts.authority,
                    finding,
                    now,
                )
            })
    })
}
