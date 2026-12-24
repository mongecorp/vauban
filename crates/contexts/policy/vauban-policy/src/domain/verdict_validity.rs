//! How long a verdict holds while none of its inputs changes.

use time::{Duration, OffsetDateTime};

use super::{ArtefactFacts, Policy, Rule, Verdict};

/// How long a refusal for stale advisory data is kept: a refresh may end it at any moment.
const STALE_ADVISORY_DATA_KEPT_FOR: Duration = Duration::minutes(5);

/// How long a refusal for what is not read yet is kept: an upstream asked again may have answered,
/// and a signature's algorithm may have been read.
const NOT_READ_YET_KEPT_FOR: Duration = Duration::minutes(5);

impl Policy {
    /// When a waiver or a time rule could next change `verdict`, judged on `facts` at `now`; none
    /// when only its inputs can. A rule after the one that refuses changes nothing.
    pub fn holds_until(
        &self,
        verdict: &Verdict,
        facts: &ArtefactFacts,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        let refusing = match verdict {
            Verdict::NonCompliant { denial, .. } => Some(denial.rule.as_str()),
            Verdict::Compliant { .. } | Verdict::Unevaluable { .. } => None,
        };
        let passed = self
            .rules()
            .iter()
            .take_while(|rule| Some(rule.id.as_str()) != refusing)
            .filter_map(|rule| fires_after(&rule.rule, facts));
        let refused = self
            .rules()
            .iter()
            .find(|rule| Some(rule.id.as_str()) == refusing)
            .and_then(|rule| may_relent_at(&rule.rule, now));
        let asked_again = match verdict {
            Verdict::NonCompliant { denial, .. } => denial
                .is_awaiting_what_is_not_read()
                .then(|| now + NOT_READ_YET_KEPT_FOR),
            Verdict::Compliant { .. } | Verdict::Unevaluable { .. } => None,
        };
        passed
            .chain(refused)
            .chain(asked_again)
            .chain(facts.waived_until(now))
            .min()
    }

    /// Whether time alone can change a verdict under these rules.
    pub fn changes_with_time(&self) -> bool {
        self.rules().iter().any(|authored| {
            matches!(
                authored.rule,
                Rule::ArtefactStaleness { .. } | Rule::AdvisoryDataStaleness { .. }
            )
        })
    }

    /// The rules that refuse whatever they judge while the advisory data dates from
    /// `refreshed_at`.
    pub fn refusing_for_old_advisory_data(
        &self,
        refreshed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Vec<String> {
        self.rules()
            .iter()
            .filter(|authored| is_advisory_data_too_old(&authored.rule, refreshed_at, now))
            .map(|authored| authored.id.clone())
            .collect()
    }
}

fn is_advisory_data_too_old(
    rule: &Rule,
    refreshed_at: OffsetDateTime,
    now: OffsetDateTime,
) -> bool {
    matches!(rule, Rule::AdvisoryDataStaleness { maximum_age_hours }
        if now - refreshed_at > Duration::hours(i64::from(*maximum_age_hours)))
}

/// The last instant a time rule that did not fire on `facts` still passes them.
fn fires_after(rule: &Rule, facts: &ArtefactFacts) -> Option<OffsetDateTime> {
    match rule {
        Rule::ArtefactStaleness { maximum_age_days } => facts
            .aged_from
            .checked_add(Duration::days(i64::from(*maximum_age_days))),
        Rule::AdvisoryDataStaleness { maximum_age_hours } => facts
            .advisories_refreshed_at
            .checked_add(Duration::hours(i64::from(*maximum_age_hours))),
        Rule::SeverityThreshold { .. }
        | Rule::ScoreThreshold { .. }
        | Rule::FixAvailable { .. }
        | Rule::LicenceAllow { .. }
        | Rule::LicenceDeny { .. }
        | Rule::UndeterminedLicence
        | Rule::CompositionQuality { .. }
        | Rule::ComponentsKnown
        | Rule::SignatureRequired
        | Rule::ProvenanceRequired { .. } => None,
    }
}

/// When a rule that refused is asked again though no input changed.
fn may_relent_at(rule: &Rule, now: OffsetDateTime) -> Option<OffsetDateTime> {
    match rule {
        Rule::AdvisoryDataStaleness { .. } => Some(now + STALE_ADVISORY_DATA_KEPT_FOR),
        Rule::ArtefactStaleness { .. }
        | Rule::SeverityThreshold { .. }
        | Rule::ScoreThreshold { .. }
        | Rule::FixAvailable { .. }
        | Rule::LicenceAllow { .. }
        | Rule::LicenceDeny { .. }
        | Rule::UndeterminedLicence
        | Rule::CompositionQuality { .. }
        | Rule::ComponentsKnown
        | Rule::SignatureRequired
        | Rule::ProvenanceRequired { .. } => None,
    }
}
