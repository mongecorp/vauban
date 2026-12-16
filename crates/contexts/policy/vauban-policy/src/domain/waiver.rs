use time::{Duration, OffsetDateTime};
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
    /// The records that id named when the waiver was granted; the findings it covers carry one.
    pub records: Vec<String>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
}

impl Waiver {
    /// The longest a waiver may last: no document gives a value yet.
    pub const LONGEST: Duration = Duration::days(90);

    /// How long before its expiry a waiver is surfaced as expiring.
    pub const NOTICE: Duration = Duration::days(7);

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
            advisory: request.advisory,
            scope: request.scope,
            authority: request.authority,
            justification: request.justification,
            granted_at: now,
            expires_at: request.expires_at,
        })
    }

    /// The waiver covering the findings of `records`, the records its advisory names; refused when
    /// it names none.
    pub fn naming(self, records: Vec<String>) -> Result<Self, InvalidWaiver> {
        if records.is_empty() {
            return Err(InvalidWaiver::UnknownAdvisory);
        }
        Ok(Self { records, ..self })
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
        let is_in_scope = match &self.scope {
            WaiverScope::Finding {
                artefact: waived,
                component: waived_component,
            } => waived == artefact && waived_component == component,
            WaiverScope::Artefact { artefact: waived } => waived == artefact,
            WaiverScope::Repository { repository: waived } => waived == repository,
            WaiverScope::Component {
                component: waived_component,
            } => waived_component == component,
        };
        is_in_scope
            && self.authority == authority
            && self.records.iter().any(|record| record == advisory)
            && now < self.expires_at
    }
}
