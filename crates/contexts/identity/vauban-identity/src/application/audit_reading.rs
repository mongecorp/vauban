//! Reading the audit record as an install administrator, every reference named as it is named
//! when read.

use std::collections::HashMap;

use vauban_identity_contract::{
    Action, AuditError, Authorisation, AuthorisationError, Outcome, PrincipalId, Resource,
};

use super::port::{
    AuditNames, AuditRecords, IdentityStoreError, KeptRecord, RecordFilter, RecordPlace,
    RecordTarget, RepositoryDirectory,
};

/// How many records a page holds.
pub const AUDIT_PAGE: i64 = 50;

/// Who acted, when Vauban acted by itself.
const VAUBAN: &str = "Vauban (system)";

/// What a reader asks of the record, naming principals and repositories as a person does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// A principal's exact name, or `Vauban (system)`.
    pub actor: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    /// A repository's name, an artefact's digest, a principal's name or a waiver's id.
    pub target: Option<String>,
    pub from: Option<time::OffsetDateTime>,
    pub to: Option<time::OffsetDateTime>,
}

/// A record, with the names its references carry now; none for a reference nothing names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRecord {
    pub kept: KeptRecord,
    pub actor: Option<String>,
    pub authority: Option<String>,
    pub delegation: Vec<Option<String>>,
    pub token: Option<String>,
    pub repository: Option<String>,
    pub principal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    pub records: Vec<NamedRecord>,
    /// Where the next page begins; none on the last.
    pub next: Option<RecordPlace>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuditReadingError {
    #[error("only an install administrator may read the audit record")]
    NotAdministrator,
    #[error(transparent)]
    Records(#[from] AuditError),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// The ports a reading goes through.
pub struct AuditReading<'a, R, N, D, Z> {
    pub records: &'a R,
    pub names: &'a N,
    pub directory: &'a D,
    pub authorisation: &'a Z,
}

impl<R, N, D, Z> AuditReading<'_, R, N, D, Z>
where
    R: AuditRecords,
    N: AuditNames,
    D: RepositoryDirectory,
    Z: Authorisation,
{
    /// One page of the records `query` asks for, newest first, after `after` when given.
    pub async fn page(
        &self,
        caller: PrincipalId,
        query: &AuditQuery,
        after: Option<RecordPlace>,
    ) -> Result<AuditPage, AuditReadingError> {
        let decision = self
            .authorisation
            .check(caller, Action::Administer, Resource::install())
            .await?;
        if decision.outcome() != Outcome::Permitted {
            return Err(AuditReadingError::NotAdministrator);
        }
        let Some(filter) = self.filter(query).await? else {
            return Ok(AuditPage {
                records: Vec::new(),
                next: None,
            });
        };
        let mut kept = self.records.page(&filter, after, AUDIT_PAGE + 1).await?;
        let next = if kept.len() as i64 > AUDIT_PAGE {
            kept.truncate(AUDIT_PAGE as usize);
            kept.last().map(|last| RecordPlace {
                recorded_at: last.recorded_at,
                id: last.id,
            })
        } else {
            None
        };
        Ok(AuditPage {
            records: self.named(kept).await?,
            next,
        })
    }

    /// The query by reference; none when a name it gives names nothing, so nothing can match.
    async fn filter(&self, query: &AuditQuery) -> Result<Option<RecordFilter>, IdentityStoreError> {
        let actor = match &query.actor {
            Some(name) if name == VAUBAN => Some(PrincipalId::SYSTEM.as_uuid()),
            Some(name) => match self.names.principal_named(name).await? {
                Some(id) => Some(id),
                None => return Ok(None),
            },
            None => None,
        };
        let target = match &query.target {
            Some(target) => match self.target(target).await? {
                Some(target) => Some(target),
                None => return Ok(None),
            },
            None => None,
        };
        Ok(Some(RecordFilter {
            actor,
            action: query.action.clone(),
            outcome: query.outcome.clone(),
            target,
            from: query.from,
            to: query.to,
        }))
    }

    /// Everything `text` may name; none when it names nothing.
    async fn target(&self, text: &str) -> Result<Option<RecordTarget>, IdentityStoreError> {
        let target = RecordTarget {
            repository: self.directory.id_of(text).await?,
            artefact: text.contains(':').then(|| text.to_owned()),
            principal: self.names.principal_named(text).await?,
            waiver: uuid::Uuid::parse_str(text).ok(),
        };
        let names_something = target.repository.is_some()
            || target.artefact.is_some()
            || target.principal.is_some()
            || target.waiver.is_some();
        Ok(names_something.then_some(target))
    }

    async fn named(&self, kept: Vec<KeptRecord>) -> Result<Vec<NamedRecord>, IdentityStoreError> {
        let principals = self.names.principals(&principal_references(&kept)).await?;
        let tokens = self
            .names
            .tokens(
                &kept
                    .iter()
                    .filter_map(|record| record.token)
                    .collect::<Vec<_>>(),
            )
            .await?;
        let repositories = self.repository_names(&kept).await?;
        let name = |id: &uuid::Uuid| {
            if *id == PrincipalId::SYSTEM.as_uuid() {
                return Some(VAUBAN.to_owned());
            }
            principals.get(id).cloned()
        };
        Ok(kept
            .into_iter()
            .map(|kept| NamedRecord {
                actor: name(&kept.actor),
                authority: name(&kept.authority),
                delegation: kept.delegation.iter().map(name).collect(),
                token: kept.token.and_then(|token| tokens.get(&token).cloned()),
                repository: kept
                    .repository
                    .and_then(|repository| repositories.get(&repository).cloned()),
                principal: kept.principal.as_ref().and_then(name),
                kept,
            })
            .collect())
    }

    async fn repository_names(
        &self,
        kept: &[KeptRecord],
    ) -> Result<HashMap<uuid::Uuid, String>, IdentityStoreError> {
        let mut names = HashMap::new();
        for repository in kept.iter().filter_map(|record| record.repository) {
            if names.contains_key(&repository) {
                continue;
            }
            if let Some(name) = self.directory.name_of(repository).await? {
                names.insert(repository, name);
            }
        }
        Ok(names)
    }
}

/// Every principal the records refer to, once each.
fn principal_references(kept: &[KeptRecord]) -> Vec<uuid::Uuid> {
    let mut ids: Vec<_> = kept
        .iter()
        .flat_map(|record| {
            [record.actor, record.authority]
                .into_iter()
                .chain(record.delegation.iter().copied())
                .chain(record.principal)
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}
