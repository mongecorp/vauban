use std::collections::{BTreeSet, HashMap};

use vauban_composition::contract::{PackageKind, PackageKinds};

use super::port::EcosystemsHeld;
use crate::contract::{
    ComparedComponents, Comparison, FindingsUnavailable, UncomparedComponents,
    UncomparedUnavailable,
};
use crate::domain::{ecosystem_of, system_of};

/// Compares what an artefact is made of with the ecosystems the install holds advisories for.
pub struct ComponentComparison<K, E> {
    pub kinds: K,
    pub ecosystems: E,
}

impl<K: PackageKinds, E: EcosystemsHeld> ComponentComparison<K, E> {
    /// The comparison of each of `digests` a component is recorded of.
    async fn among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Comparison>, FindingsUnavailable> {
        let kinds = self
            .kinds
            .kinds_among(digests)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let ecosystems: BTreeSet<String> = kinds.values().flatten().filter_map(ecosystem).collect();
        let ecosystems: Vec<String> = ecosystems.into_iter().collect();
        let held = self.ecosystems.held_among(&ecosystems).await?;
        Ok(kinds
            .into_iter()
            .map(|(digest, kinds)| (digest, compared(&kinds, &held)))
            .collect())
    }
}

impl<K: PackageKinds, E: EcosystemsHeld> ComparedComponents for ComponentComparison<K, E> {
    async fn comparison(&self, digest: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        Ok(self.among(&[digest.to_owned()]).await?.remove(digest))
    }
}

impl<K: PackageKinds, E: EcosystemsHeld> UncomparedComponents for ComponentComparison<K, E> {
    async fn uncompared_among(
        &self,
        digests: &[String],
    ) -> Result<Vec<u64>, UncomparedUnavailable> {
        let comparisons = self
            .among(digests)
            .await
            .map_err(|error| UncomparedUnavailable(Box::new(error)))?;
        Ok(digests
            .iter()
            .map(|digest| comparisons.get(digest).map_or(0, |read| read.uncompared))
            .collect())
    }
}

fn compared(kinds: &[PackageKind], held: &[String]) -> Comparison {
    let (compared, uncompared): (Vec<_>, Vec<_>) = kinds
        .iter()
        .partition(|kind| ecosystem(kind).is_some_and(|named| held.contains(&named)));
    Comparison {
        components: components(&compared) + components(&uncompared),
        uncompared: components(&uncompared),
        uncompared_systems: systems(&uncompared),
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
