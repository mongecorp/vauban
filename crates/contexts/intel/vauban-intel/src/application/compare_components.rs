use std::collections::BTreeSet;

use vauban_composition::contract::{PackageKind, PackageKinds};

use super::port::EcosystemsHeld;
use crate::contract::{ComparedComponents, Comparison, FindingsUnavailable};
use crate::domain::{ecosystem_of, system_of};

/// Compares what an artefact is made of with the ecosystems the install holds advisories for.
pub struct ComponentComparison<K, E> {
    pub kinds: K,
    pub ecosystems: E,
}

impl<K: PackageKinds, E: EcosystemsHeld> ComparedComponents for ComponentComparison<K, E> {
    async fn comparison(&self, digest: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        let kinds = self
            .kinds
            .kinds_of(digest)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        if kinds.is_empty() {
            return Ok(None);
        }
        let ecosystems: Vec<String> = kinds.iter().filter_map(ecosystem).collect();
        let held = self.ecosystems.held_among(&ecosystems).await?;
        let (compared, uncompared): (Vec<_>, Vec<_>) = kinds
            .iter()
            .partition(|kind| ecosystem(kind).is_some_and(|named| held.contains(&named)));
        Ok(Some(Comparison {
            components: components(&compared) + components(&uncompared),
            uncompared: components(&uncompared),
            uncompared_systems: systems(&uncompared),
        }))
    }
}

fn ecosystem(kind: &PackageKind) -> Option<String> {
    ecosystem_of(&kind.purl_type, kind.distro.as_deref())
}

fn components(kinds: &[&PackageKind]) -> u64 {
    kinds.iter().map(|kind| kind.components).sum()
}

/// Each once, in alphabetical order.
fn systems(kinds: &[&PackageKind]) -> Vec<String> {
    let named: BTreeSet<String> = kinds
        .iter()
        .filter_map(|kind| system_of(&kind.purl_type, kind.distro.as_deref()))
        .collect();
    named.into_iter().collect()
}
