use spdx::Expression;
use time::{Duration, OffsetDateTime};
use vauban_composition::contract::{CompositionQuality, Licence, Occurrence};
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};

use super::{
    ArtefactFacts, AuthoredRule, Decision, Denial, Finding, Judged, Policy, Rule,
    UnevaluableReason, Verdict, VerdictKey,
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
                ..denial_naming(fired, cause)
            }));
        }
        if matches!(facts.composition, CompositionQuality::Unknown { .. }) {
            return Decision::Unevaluable(UnevaluableReason::CompositionUnknown);
        }
        Decision::Compliant
    }
}

/// What made a rule fire: a finding, a component where it was found, a signature, an age
/// and when it is counted from, or the artefact as a whole.
enum Cause<'a> {
    Finding(&'a Finding),
    Occurrence(&'a Occurrence),
    Signature(SignatureShortfall, Option<String>),
    Age(OffsetDateTime),
    Artefact,
}

fn denial_naming(fired: &AuthoredRule, cause: Cause) -> Denial {
    let denial = Denial::mint(fired.id.clone(), fired.author.clone(), fired.modified_at);
    match cause {
        Cause::Finding(finding) => Denial {
            advisory: Some(finding.advisory.clone()),
            component: Some(finding.component.clone()),
            path: Some(finding.path.clone()),
            severity: Some(finding.severity),
            fixed_version: finding.fixed_version.clone(),
            ..denial
        },
        Cause::Occurrence(occurrence) => Denial {
            component: Some(occurrence.component.purl.clone()),
            path: Some(occurrence.path.clone()),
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
            .map(Cause::Occurrence),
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
        rule => fires_on_the_artefact(rule, facts, now).then_some(Cause::Artefact),
    }
}

fn fires_on_the_artefact(rule: &Rule, facts: &ArtefactFacts, now: OffsetDateTime) -> bool {
    match rule {
        Rule::CompositionQuality { refuses_partial } => match facts.composition {
            CompositionQuality::Complete => false,
            CompositionQuality::Partial { .. } => *refuses_partial,
            CompositionQuality::Unknown { .. } => true,
        },
        Rule::ProvenanceRequired { builder, source } => match &facts.provenance {
            None => true,
            Some(provenance) => {
                builder
                    .as_ref()
                    .is_some_and(|builder| *builder != provenance.builder)
                    || source
                        .as_ref()
                        .is_some_and(|source| *source != provenance.source)
            }
        },
        Rule::AdvisoryDataStaleness { maximum_age_hours } => {
            now - facts.advisories_refreshed_at > Duration::hours(i64::from(*maximum_age_hours))
        }
        Rule::SignatureRequired
        | Rule::ArtefactStaleness { .. }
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
    facts
        .occurrences
        .iter()
        .find(|occurrence| readable(&occurrence.component.licence).is_some_and(|e| refuses(&e)))
        .map(Cause::Occurrence)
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
