use vauban_ecosystem::contract::Ecosystem;

use super::{Repository, RepositoryKind};

/// What a list of repositories is narrowed to: each criterion left unset admits every repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepositoryFilter {
    pub kind: Option<RepositoryKind>,
    pub ecosystem: Option<Ecosystem>,
    pub is_enforcement_enabled: Option<bool>,
    pub name_prefix: Option<String>,
}

impl RepositoryFilter {
    pub fn admits(&self, repository: &Repository) -> bool {
        self.kind.is_none_or(|kind| repository.kind() == kind)
            && self
                .ecosystem
                .is_none_or(|ecosystem| repository.ecosystem() == ecosystem)
            && self
                .is_enforcement_enabled
                .is_none_or(|enabled| repository.is_enforcement_enabled() == enabled)
            && self
                .name_prefix
                .as_deref()
                .is_none_or(|prefix| repository.name().to_string().starts_with(prefix))
    }
}
