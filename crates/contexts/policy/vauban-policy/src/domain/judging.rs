use spdx::Expression;
use time::{Duration, OffsetDateTime};
use vauban_composition::contract::{CompositionQuality, Licence, Occurrence};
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

fn denial_naming(fired: &AuthoredRule, cause: Cause) -> Denial {
    let denial = Denial {
        kind: Some(RefusalKind::of(&fired.rule)),
        ..Denial::mint(fired.id.clone(), fired.author.clone(), fired.modified_at)
    };
    match cause {
        Cause::Finding(finding) => Denial {
            advisory: Some(finding.advisory.clone()),
            component: Some(finding.component.clone()),
            path: Some(finding.path.clone()),
            severity: Some(finding.severity),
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
        Rule::SeverityThreshold { minimum } => unwaived(facts, now)
            .find(|finding| finding.severity >= *minimum)
            .map(Cause::Finding),
        Rule::ScoreThreshold { minimum } => unwaived(facts, now)
            .find(|finding| finding.score.is_some_and(|score| score >= *minimum))
            .map(Cause::Finding),
        Rule::FixAvailable { minimum } => unwaived(facts, now)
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
        Rule::ProvenanceRequired { builder, source } => {
            unvouched(&facts.provenance, builder.as_deref(), source.as_deref())
                .map(|shortfall| Cause::Provenance(shortfall, facts.trusted_by.clone()))
        }
        rule => fires_on_the_artefact(rule, facts, now).then_some(Cause::Artefact),
    }
}

/// Why no provenance a trusted signer vouches for names the `builder` and `source` required,
/// naming the one that came closest: vouched for, then by an algorithm not accepted, then
/// signed by an untrusted signer, then unverified; none when one does.
fn unvouched(
    read: &ProvenanceRead,
    builder: Option<&str>,
    source: Option<&str>,
) -> Option<ProvenanceShortfall> {
    let required_builder = builder.map(str::to_owned);
    let required_source = source.map(str::to_owned);
    let attached = match read {
        ProvenanceRead::Attached(attached) => attached,
        ProvenanceRead::NotReadForPackages => return Some(ProvenanceShortfall::NotReadForPackages),
        ProvenanceRead::UpstreamNotAsked => {
            return Some(ProvenanceShortfall::NoneAttached {
                is_upstream_to_ask: true,
                required_builder,
                required_source,
            });
        }
    };
    let is_required = |provenance: &AttachedProvenance| {
        builder.is_none_or(|builder| builder == provenance.builder)
            && source.is_none_or(|source| source == provenance.source)
    };
    let is_trusted = |provenance: &&AttachedProvenance| {
        matches!(provenance.standing, AttestationStanding::Trusted { .. })
    };
    if attached.iter().filter(is_trusted).any(is_required) {
        return None;
    }
    let closest = attached
        .iter()
        .min_by_key(|provenance| match provenance.standing {
            AttestationStanding::Trusted { .. } => 0,
            AttestationStanding::Unaccepted { .. } => 1,
            AttestationStanding::SignedByUntrusted { .. } => 2,
            AttestationStanding::Unverified(_) => 3,
        });
    let Some(closest) = closest else {
        return Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder,
            required_source,
        });
    };
    let attestation = closest.attestation_digest.clone();
    Some(match &closest.standing {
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
    })
}

fn fires_on_the_artefact(rule: &Rule, facts: &ArtefactFacts, now: OffsetDateTime) -> bool {
    match rule {
        Rule::CompositionQuality {
            refuses_partial,
            accepts_signed_supply,
        } => match (&facts.composition, &facts.supplied) {
            (CompositionQuality::Complete, _) => false,
            (CompositionQuality::Partial { .. }, _) => *refuses_partial,
            (CompositionQuality::Unknown { .. }, Some(SupplyStanding::JudgedOn(supplied)))
                if *accepts_signed_supply =>
            {
                supplied.uncompared > 0 && *refuses_partial
            }
            (CompositionQuality::Unknown { .. }, _) => true,
        },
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

/// The findings no live waiver covers: a waiver suppresses a finding's effect, never the finding.
fn unwaived(facts: &ArtefactFacts, now: OffsetDateTime) -> impl Iterator<Item = &Finding> + '_ {
    facts.findings.iter().filter(move |finding| {
        !facts.waivers.iter().any(|waiver| {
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
