use std::collections::{BTreeMap, BTreeSet};

use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use super::Finding;

/// What a waiver suppresses an advisory within; the finding itself by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiverScope {
    Finding { artefact: String, component: String },
    Artefact { artefact: String },
    Repository { repository: String },
    Component { component: String },
}

/// A waiver as asked for, before it is granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverRequest {
    pub advisory: String,
    pub scope: WaiverScope,
    /// The repository whose authority grants it, and later revokes or lapses it.
    pub authority: Uuid,
    pub justification: String,
    pub expires_at: OffsetDateTime,
}

/// A justified, expiring suppression of an advisory's effect on policy; never a deletion of the
/// finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiver {
    pub id: Uuid,
    /// The advisory as it was asked for: its record id or an alias of it.
    pub advisory: String,
    /// The records that were that advisory when the waiver was granted, under their own id or an
    /// alias; the findings it covers carry one.
    pub records: Vec<String>,
    /// Whether it also covers every record that comes from that advisory alone, published before it
    /// or after; a waiver granted before Vauban read what a record comes from does not.
    pub covers_upstream: bool,
    pub scope: WaiverScope,
    pub authority: Uuid,
    pub justification: String,
    pub granted_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A waiver as the register keeps it: in force, or ended and kept for the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWaiver {
    pub waiver: Waiver,
    pub ended: Option<WaiverEnd>,
}

/// Where a registered waiver stands at a moment, as the register shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaiverStanding {
    InForce,
    /// In force, and lapsing within [`Waiver::NOTICE`].
    Expiring,
    /// Past its expiry, before maintenance lapses it: it no longer suppresses.
    Expired,
    Ended(WaiverEnd),
}

impl RegisteredWaiver {
    pub fn standing(&self, now: OffsetDateTime) -> WaiverStanding {
        if let Some(ended) = self.ended {
            return WaiverStanding::Ended(ended);
        }
        if self.waiver.expires_at <= now {
            return WaiverStanding::Expired;
        }
        if self.waiver.expires_at <= now + Waiver::NOTICE {
            return WaiverStanding::Expiring;
        }
        WaiverStanding::InForce
    }
}

/// How a waiver stopped suppressing: taken back by someone, or lapsed at its expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaiverEnd {
    Revoked { at: OffsetDateTime },
    Lapsed { at: OffsetDateTime },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidWaiver {
    #[error("a waiver needs a justification")]
    Unjustified,
    #[error("a waiver cannot outlast the configured cap")]
    BeyondCap,
    #[error("a waiver must expire in the future")]
    AlreadyExpired,
    #[error(
        "the advisory names no advisory Vauban knows: check the id, or wait for the next feed sync"
    )]
    UnknownAdvisory,
    #[error("{advisory} is one CVE of a record standing for others")]
    SharedRecord {
        advisory: String,
        records: Vec<String>,
        others: Vec<String>,
    },
}

/// A record an advisory id names, every other id it stands for, and those it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedAdvisory {
    pub record: String,
    pub aliases: Vec<String>,
    pub upstream: Vec<String>,
}

impl NamedAdvisory {
    /// Whether `id` is its own id or an alias.
    fn is(&self, id: &str) -> bool {
        is_among(id, self.aliases.iter().chain([&self.record]))
    }

    /// Whether it comes from `id` and from no other vulnerability.
    fn comes_from_alone(&self, id: &str) -> bool {
        is_among(id, self.upstream.iter()) && self.vulnerabilities().len() == 1
    }

    /// The CVEs it is, by its own id or an alias.
    fn aliased_cves(&self) -> BTreeSet<&str> {
        cves_among(self.aliases.iter().chain([&self.record]))
    }

    /// The vulnerabilities it concerns: its CVEs, or without any the ids it names of the database
    /// it names most of, since one database may publish a CVE twice.
    fn vulnerabilities(&self) -> BTreeSet<&str> {
        let ids = self.aliases.iter().chain(&self.upstream);
        let cves = cves_among(ids.chain([&self.record]));
        if !cves.is_empty() {
            return cves;
        }
        let mut by_database: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for id in &self.upstream {
            let database = id.split('-').next().unwrap_or(id);
            by_database.entry(database).or_default().insert(id);
        }
        by_database
            .into_values()
            .max_by_key(BTreeSet::len)
            .unwrap_or_default()
    }
}

fn is_among<'a>(id: &str, mut ids: impl Iterator<Item = &'a String>) -> bool {
    ids.any(|among| among.eq_ignore_ascii_case(id))
}

fn cves_among<'a>(ids: impl Iterator<Item = &'a String>) -> BTreeSet<&'a str> {
    ids.filter_map(|id| cve_in(id)).collect()
}

/// The CVE an id is, a distribution's own id of it included: `UBUNTU-CVE-2026-1234`.
fn cve_in(id: &str) -> Option<&str> {
    id.find("CVE-").map(|start| &id[start..])
}

/// Among the records a waiver's advisory names, those that are it, those that come from it alone,
/// and those the waiver leaves out because they concern other CVEs too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaiverReach {
    pub records: Vec<String>,
    pub coming_from_it: Vec<String>,
    pub leaves_out: Vec<String>,
}

/// What a waiver of `advisory` reaches among `records`. By its own id a record is covered whole; by
/// any other, only when it concerns one vulnerability. Refused when a record aliases several CVEs,
/// or when every record concerns several vulnerabilities; and when there is no record.
pub fn reach_of(advisory: &str, records: &[NamedAdvisory]) -> Result<WaiverReach, InvalidWaiver> {
    if records.is_empty() {
        return Err(InvalidWaiver::UnknownAdvisory);
    }
    let by_another_id = || records.iter().filter(|named| named.record != advisory);
    let aliasing_several: Vec<&NamedAdvisory> = by_another_id()
        .filter(|named| named.aliased_cves().len() > 1)
        .collect();
    if !aliasing_several.is_empty() {
        return Err(shared(advisory, &aliasing_several));
    }
    let gathering_several: Vec<&NamedAdvisory> = by_another_id()
        .filter(|named| named.vulnerabilities().len() > 1)
        .collect();
    if gathering_several.len() == records.len() {
        return Err(shared(advisory, &gathering_several));
    }
    let leaves_out: Vec<String> = gathering_several
        .iter()
        .map(|named| named.record.clone())
        .collect();
    let (records, coming_from_it): (Vec<&NamedAdvisory>, Vec<&NamedAdvisory>) = records
        .iter()
        .filter(|named| !leaves_out.contains(&named.record))
        .partition(|named| named.is(advisory));
    let ids = |named: Vec<&NamedAdvisory>| named.iter().map(|named| named.record.clone()).collect();
    Ok(WaiverReach {
        records: ids(records),
        coming_from_it: ids(coming_from_it),
        leaves_out,
    })
}

fn shared(advisory: &str, records: &[&NamedAdvisory]) -> InvalidWaiver {
    let others: BTreeSet<&str> = records
        .iter()
        .flat_map(|named| named.vulnerabilities())
        .filter(|other| *other != cve_in(advisory).unwrap_or(advisory))
        .collect();
    InvalidWaiver::SharedRecord {
        advisory: advisory.to_owned(),
        records: records.iter().map(|named| named.record.clone()).collect(),
        others: others.into_iter().map(str::to_owned).collect(),
    }
}

impl Waiver {
    /// The longest a waiver may last: no document gives a value yet.
    pub const LONGEST: Duration = Duration::days(90);

    /// How long before its expiry a waiver is surfaced as expiring.
    pub const NOTICE: Duration = Duration::days(7);

    /// The latest day a waiver granted at `now` may last to, ending as that day starts.
    pub fn latest_expiry(now: OffsetDateTime) -> Date {
        (now + Self::LONGEST).date()
    }

    /// Refuses a waiver without a justification, or expiring past [`Self::LONGEST`] from `now`.
    pub fn grant(request: WaiverRequest, now: OffsetDateTime) -> Result<Self, InvalidWaiver> {
        if request.justification.trim().is_empty() {
            return Err(InvalidWaiver::Unjustified);
        }
        if request.expires_at <= now {
            return Err(InvalidWaiver::AlreadyExpired);
        }
        if request.expires_at > now + Self::LONGEST {
            return Err(InvalidWaiver::BeyondCap);
        }
        Ok(Self {
            id: Uuid::now_v7(),
            records: vec![request.advisory.clone()],
            covers_upstream: true,
            advisory: request.advisory,
            scope: request.scope,
            authority: request.authority,
            justification: request.justification,
            granted_at: now,
            expires_at: request.expires_at,
        })
    }

    /// The waiver covering the findings of `records`, those that are its advisory.
    pub fn naming(self, records: Vec<String>) -> Self {
        Self { records, ..self }
    }

    /// The waiver naming too, where it covers them, those of the advisories `found` that come from
    /// its own alone.
    pub fn reaching(mut self, found: &[NamedAdvisory]) -> Self {
        if self.covers_upstream {
            let coming_from_it = found
                .iter()
                .filter(|named| named.comes_from_alone(&self.advisory))
                .map(|named| named.record.clone());
            self.records.extend(coming_from_it);
        }
        self
    }

    /// Whether, at `now`, this waiver suppresses `finding` of the artefact `artefact` in
    /// `repository`, judged under `authority`.
    pub fn covers(
        &self,
        artefact: &str,
        repository: &str,
        authority: Uuid,
        finding: &Finding,
        now: OffsetDateTime,
    ) -> bool {
        self.suppresses(
            artefact,
            repository,
            authority,
            &finding.advisory,
            &finding.component,
            now,
        )
    }

    /// Whether, at `now`, this waiver suppresses `advisory` in `component` of the artefact
    /// `artefact` in `repository`, judged under `authority`.
    pub fn suppresses(
        &self,
        artefact: &str,
        repository: &str,
        authority: Uuid,
        advisory: &str,
        component: &str,
        now: OffsetDateTime,
    ) -> bool {
        self.is_within(artefact, repository, authority)
            && self.is_about(component)
            && self.records.iter().any(|record| record == advisory)
            && now < self.expires_at
    }

    /// Whether it may suppress findings of the artefact `artefact` in `repository`, judged under
    /// `authority`.
    pub fn is_within(&self, artefact: &str, repository: &str, authority: Uuid) -> bool {
        let is_in_scope = match &self.scope {
            WaiverScope::Finding {
                artefact: waived, ..
            }
            | WaiverScope::Artefact { artefact: waived } => waived == artefact,
            WaiverScope::Repository { repository: waived } => waived == repository,
            WaiverScope::Component { .. } => true,
        };
        is_in_scope && self.authority == authority
    }

    fn is_about(&self, component: &str) -> bool {
        match &self.scope {
            WaiverScope::Finding {
                component: waived, ..
            }
            | WaiverScope::Component { component: waived } => waived == component,
            WaiverScope::Artefact { .. } | WaiverScope::Repository { .. } => true,
        }
    }
}
