use spdx::Expression;
use time::{Duration, OffsetDateTime};
use vauban_composition::contract::{CompositionQuality, Licence};

use super::{
    ArtefactFacts, AuthoredRule, Denial, Finding, Policy, Rule, UnevaluableReason, Verdict,
    VerdictKey,
};

impl Policy {
    /// The first rule that fires, in policy order, is the one the denial names.
    pub fn judge(&self, key: VerdictKey, facts: &ArtefactFacts, now: OffsetDateTime) -> Verdict {
        if let Some(fired) = self
            .rules()
            .iter()
            .find(|rule| fires(&rule.rule, facts, now))
        {
            return Verdict::NonCompliant {
                key,
                denial: denial_naming(fired),
            };
        }
        if matches!(facts.composition, CompositionQuality::Unknown { .. }) {
            return Verdict::Unevaluable {
                key,
                reason: UnevaluableReason::CompositionUnknown,
            };
        }
        Verdict::Compliant { key }
    }
}

fn denial_naming(fired: &AuthoredRule) -> Denial {
    Denial::mint(fired.id.clone(), fired.author.clone(), fired.modified_at)
}

fn fires(rule: &Rule, facts: &ArtefactFacts, now: OffsetDateTime) -> bool {
    match rule {
        Rule::SeverityThreshold { minimum } => {
            unwaived(facts, now).any(|finding| finding.severity >= *minimum)
        }
        Rule::ScoreThreshold { minimum } => {
            unwaived(facts, now).any(|finding| finding.score.is_some_and(|score| score >= *minimum))
        }
        Rule::FixAvailable { minimum } => unwaived(facts, now)
            .any(|finding| finding.fixed_version.is_some() && finding.severity >= *minimum),
        Rule::LicenceAllow { licences } => readable_licences(facts)
            .any(|expression| !expression.evaluate(|required| is_listed(licences, required))),
        Rule::LicenceDeny { licences } => readable_licences(facts)
            .any(|expression| !expression.evaluate(|required| !is_listed(licences, required))),
        Rule::UndeterminedLicence => facts
            .occurrences
            .iter()
            .any(|occurrence| readable(&occurrence.component.licence).is_none()),
        Rule::CompositionQuality { refuses_partial } => match facts.composition {
            CompositionQuality::Complete => false,
            CompositionQuality::Partial { .. } => *refuses_partial,
            CompositionQuality::Unknown { .. } => true,
        },
        Rule::SignatureRequired => !facts.is_signature_verified,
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
        Rule::ArtefactStaleness { maximum_age_days } => {
            now - facts.pushed_at > Duration::days(i64::from(*maximum_age_days))
        }
        Rule::AdvisoryDataStaleness { maximum_age_hours } => {
            now - facts.advisories_refreshed_at > Duration::hours(i64::from(*maximum_age_hours))
        }
    }
}

/// The licences policy can read; one it cannot is undetermined, for that rule alone to judge.
fn readable_licences(facts: &ArtefactFacts) -> impl Iterator<Item = Expression> + '_ {
    facts
        .occurrences
        .iter()
        .filter_map(|occurrence| readable(&occurrence.component.licence))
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
        !facts
            .waivers
            .iter()
            .any(|waiver| waiver.covers(&facts.artefact, &facts.repository, finding, now))
    })
}
