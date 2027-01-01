use std::collections::HashSet;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity_contract::Caller;
use vauban_intel::contract::{AdvisoryRecords, ArtefactFindings, NamedRecord};

use super::port::{
    RepositoryNames, WaiverAccess, WaiverCounts, WaiverListing, WaiverPlace, WaiverRegister,
};
use super::waivers::named_advisories;
use crate::domain::{InvalidWaiver, RegisteredWaiver, WaiverEnd, WaiverScope, reach_of};

/// A registered waiver as its caller may see it: the repository it was granted in, by name, and
/// whether the caller may take it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleWaiver {
    pub registered: RegisteredWaiver,
    /// `None` for an authority the registry no longer declares.
    pub repository: Option<String>,
    pub may_revoke: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("no declared repository is named `{0}`")]
    UnknownRepository(String),
    #[error("the caller may not waive in that repository")]
    NotWaivable,
    #[error("no feed knows `{0}`")]
    UnknownAdvisory(String),
    #[error(transparent)]
    NotWhole(#[from] InvalidWaiver),
    #[error("the waiver register is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RegisterError {
    RegisterError::Unavailable(Box::new(error))
}

/// How many waivers a page of the register holds.
pub const WAIVERS_PAGE: i64 = 50;

/// A page of the waivers a caller may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverPage {
    pub waivers: Vec<VisibleWaiver>,
    /// Where the next page begins; none on the last.
    pub next: Option<WaiverPlace>,
    /// What the whole register holds for the caller, across every page.
    pub counts: WaiverCounts,
}

/// A page of `listing` on the authorities the caller may read; the others leave no trace.
pub async fn readable_waivers(
    register: &impl WaiverRegister,
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
    listing: WaiverListing,
    now: OffsetDateTime,
    after: Option<WaiverPlace>,
) -> Result<WaiverPage, RegisterError> {
    let declared = names.declared().await.map_err(unavailable)?;
    let authorities = register.authorities().await.map_err(unavailable)?;
    let readable = access
        .readable_among(caller, &authorities)
        .await
        .map_err(unavailable)?;
    let authorities: Vec<Uuid> = readable.iter().copied().collect();
    let counts = register
        .counts(&authorities, now)
        .await
        .map_err(unavailable)?;
    let mut registered = register
        .page(&authorities, listing, now, after, WAIVERS_PAGE + 1)
        .await
        .map_err(unavailable)?;
    let next = if registered.len() as i64 > WAIVERS_PAGE {
        registered.truncate(WAIVERS_PAGE as usize);
        registered.last().map(|last| place_in(listing, last))
    } else {
        None
    };
    Ok(WaiverPage {
        waivers: visible_among(access, &declared, caller, &readable, registered).await?,
        next,
        counts,
    })
}

fn place_in(listing: WaiverListing, kept: &RegisteredWaiver) -> WaiverPlace {
    let at = match (listing, kept.ended) {
        (WaiverListing::Ended, Some(WaiverEnd::Revoked { at } | WaiverEnd::Lapsed { at })) => at,
        _ => kept.waiver.expires_at,
    };
    WaiverPlace {
        at,
        id: kept.waiver.id,
    }
}

/// The registered waiver `id`, if `caller` may read its repository.
pub async fn readable_waiver(
    register: &impl WaiverRegister,
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
    id: Uuid,
) -> Result<Option<VisibleWaiver>, RegisterError> {
    let Some(registered) = register.registered(id).await.map_err(unavailable)? else {
        return Ok(None);
    };
    let declared = names.declared().await.map_err(unavailable)?;
    let readable = access
        .readable_among(caller, &[registered.waiver.authority])
        .await
        .map_err(unavailable)?;
    let visible = visible_among(access, &declared, caller, &readable, vec![registered]).await?;
    Ok(visible.into_iter().next())
}

/// Those of `registered` granted in `readable`, each repository asked about once.
async fn visible_among(
    access: &impl WaiverAccess,
    declared: &[(Uuid, String)],
    caller: &Caller,
    readable: &HashSet<Uuid>,
    registered: Vec<RegisteredWaiver>,
) -> Result<Vec<VisibleWaiver>, RegisterError> {
    let in_force = distinct(
        registered
            .iter()
            .filter(|kept| kept.ended.is_none() && readable.contains(&kept.waiver.authority))
            .map(|kept| kept.waiver.authority),
    );
    let waivable = access
        .waivable_among(caller, &in_force)
        .await
        .map_err(unavailable)?;
    Ok(registered
        .into_iter()
        .filter(|kept| readable.contains(&kept.waiver.authority))
        .map(|kept| {
            let authority = kept.waiver.authority;
            VisibleWaiver {
                repository: name_of(declared, authority),
                may_revoke: kept.ended.is_none() && waivable.contains(&authority),
                registered: kept,
            }
        })
        .collect())
}

fn distinct(authorities: impl Iterator<Item = Uuid>) -> Vec<Uuid> {
    authorities.collect::<HashSet<_>>().into_iter().collect()
}

/// The declared repositories the caller may waive in, by name.
pub async fn waivable_repositories(
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
) -> Result<Vec<String>, RegisterError> {
    let reached: HashSet<Uuid> = access
        .waivable(caller)
        .await
        .map_err(unavailable)?
        .into_iter()
        .collect();
    let mut waivable: Vec<String> = names
        .declared()
        .await
        .map_err(unavailable)?
        .into_iter()
        .filter(|(authority, _)| reached.contains(authority))
        .map(|(_, name)| name)
        .collect();
    waivable.sort();
    Ok(waivable)
}

/// The authority of the declared repository `name`.
pub async fn authority_named(
    names: &impl RepositoryNames,
    name: &str,
) -> Result<Uuid, RegisterError> {
    names
        .declared()
        .await
        .map_err(unavailable)?
        .into_iter()
        .find(|(_, declared)| declared == name)
        .map(|(authority, _)| authority)
        .ok_or_else(|| RegisterError::UnknownRepository(name.to_owned()))
}

/// The most records a waiver covers that are named without a finding it would suppress.
const RECORDS: usize = 10;

/// What a waiver would do before it is granted: the records it covers, each with every id it stands
/// for, those that concern other CVEs too and keep a finding, and how many findings it would
/// suppress where that is counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consequence {
    /// Those with a finding first, and up to [`RECORDS`] of the others.
    pub covers: Vec<NamedRecord>,
    /// How many more it covers than named.
    pub more_covered: usize,
    /// `None` where findings are not counted.
    pub leaves_out: Option<Vec<String>>,
    pub suppressed_findings: Option<usize>,
}

/// What a waiver of `advisory` within `scope` would cover and suppress, by the records `advisory`
/// names, asked by someone who may waive in the repository it would be granted in. Findings are
/// counted for a finding or an artefact; a broader scope waits for a read across artefacts.
pub async fn suppressed_findings(
    findings: &(impl ArtefactFindings + AdvisoryRecords),
    access: &impl WaiverAccess,
    caller: &Caller,
    authority: Uuid,
    advisory: &str,
    scope: &WaiverScope,
) -> Result<Consequence, RegisterError> {
    if !access
        .may_waive(caller, authority)
        .await
        .map_err(unavailable)?
    {
        return Err(RegisterError::NotWaivable);
    }
    let records = findings.named(advisory).await.map_err(unavailable)?;
    if records.is_empty() {
        return Err(RegisterError::UnknownAdvisory(advisory.to_owned()));
    }
    let reach = reach_of(advisory, &named_advisories(&records))?;
    let covered = records
        .into_iter()
        .filter(|record| !reach.leaves_out.contains(&record.id))
        .collect::<Vec<_>>();
    let Some(found) = found_within(findings, scope).await? else {
        let (covers, more_covered) = named_first(asked_first(covered, advisory), &HashSet::new());
        return Ok(Consequence {
            covers,
            more_covered,
            leaves_out: None,
            suppressed_findings: None,
        });
    };
    let suppressed_findings = found
        .iter()
        .filter(|advisory| covered.iter().any(|record| record.id == **advisory))
        .count();
    let found: HashSet<String> = found.into_iter().collect();
    let (covers, more_covered) = named_first(asked_first(covered, advisory), &found);
    Ok(Consequence {
        covers,
        more_covered,
        leaves_out: Some(
            reach
                .leaves_out
                .into_iter()
                .filter(|record| found.contains(record))
                .collect(),
        ),
        suppressed_findings: Some(suppressed_findings),
    })
}

/// The advisory of each finding within `scope`; `None` for a scope broader than an artefact, which
/// waits for a read across artefacts.
async fn found_within(
    findings: &impl ArtefactFindings,
    scope: &WaiverScope,
) -> Result<Option<Vec<String>>, RegisterError> {
    let (artefact, component) = match scope {
        WaiverScope::Finding {
            artefact,
            component,
        } => (artefact, Some(component)),
        WaiverScope::Artefact { artefact } => (artefact, None),
        WaiverScope::Repository { .. } | WaiverScope::Component { .. } => return Ok(None),
    };
    let found = findings.of(artefact).await.map_err(unavailable)?;
    Ok(Some(
        found
            .into_iter()
            .filter(|finding| component.is_none_or(|component| &finding.component == component))
            .map(|finding| finding.advisory)
            .collect(),
    ))
}

/// The records `found` holds, then up to [`RECORDS`] of the others, and how many are left unnamed.
fn named_first(records: Vec<NamedRecord>, found: &HashSet<String>) -> (Vec<NamedRecord>, usize) {
    let (mut named, others): (Vec<_>, Vec<_>) = records
        .into_iter()
        .partition(|record| found.contains(&record.id));
    let unnamed = others.len().saturating_sub(RECORDS);
    named.extend(others.into_iter().take(RECORDS));
    (named, unnamed)
}

/// Each record with `advisory`, the id the waiver was asked for, first among its other ids.
fn asked_first(records: Vec<NamedRecord>, advisory: &str) -> Vec<NamedRecord> {
    records
        .into_iter()
        .map(|mut record| {
            record.aliases.sort_by_key(|alias| alias != advisory);
            record
        })
        .collect()
}

fn name_of(declared: &[(Uuid, String)], authority: Uuid) -> Option<String> {
    declared
        .iter()
        .find(|(declared, _)| *declared == authority)
        .map(|(_, name)| name.clone())
}
