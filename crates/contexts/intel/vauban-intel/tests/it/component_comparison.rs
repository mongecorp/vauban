//! How many of an artefact's components were not compared with any advisory.

use std::collections::HashMap;

use vauban_composition::contract::{PackageKind, PackageKinds, ReadModelError};
use vauban_intel::application::ComponentComparison;
use vauban_intel::application::port::EcosystemsHeld;
use vauban_intel::contract::{
    ComparedComponents, Comparison, FindingsUnavailable, UncomparedComponents,
};

const DIGEST: &str = "sha256:aaaa";

struct MadeOf(HashMap<String, Vec<PackageKind>>);

impl PackageKinds for MadeOf {
    async fn kinds_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PackageKind>>, ReadModelError> {
        let mut recorded = self.0.clone();
        recorded.retain(|digest, _| digests.contains(digest));
        Ok(recorded)
    }
}

/// The ecosystems an advisory is filed under.
struct Holding(&'static [&'static str]);

impl EcosystemsHeld for Holding {
    async fn held_among(&self, ecosystems: &[String]) -> Result<Vec<String>, FindingsUnavailable> {
        Ok(ecosystems
            .iter()
            .filter(|asked| self.0.contains(&asked.as_str()))
            .cloned()
            .collect())
    }
}

/// Advisories of every ecosystem Vauban compares, for the releases the specs name.
const EVERY_ONE: Holding = Holding(&[
    "Debian:12",
    "Debian:22",
    "Alpine:v3.22",
    "npm",
    "Maven",
    "crates.io",
]);

fn of(purl_type: &str, distro: Option<&str>, components: u64) -> PackageKind {
    PackageKind {
        purl_type: purl_type.to_owned(),
        distro: distro.map(str::to_owned),
        components,
    }
}

async fn compared(kinds: Vec<PackageKind>, ecosystems: Holding) -> Option<Comparison> {
    let recorded = (!kinds.is_empty()).then(|| (DIGEST.to_owned(), kinds));
    ComponentComparison {
        kinds: MadeOf(recorded.into_iter().collect()),
        ecosystems,
    }
    .comparison(DIGEST)
    .await
    .expect("what it is made of is readable")
}

async fn uncompared(kinds: Vec<PackageKind>, ecosystems: Holding) -> Option<u64> {
    compared(kinds, ecosystems)
        .await
        .map(|comparison| comparison.uncompared)
}

#[tokio::test]
async fn a_package_whose_ecosystem_has_advisories_counts_as_compared() {
    let kinds = vec![
        of("deb", Some("debian-12"), 90),
        of("apk", Some("alpine-3.22.1"), 5),
        of("npm", None, 4),
        of("maven", None, 1),
        of("cargo", None, 2),
    ];

    assert_eq!(
        compared(kinds, EVERY_ONE).await,
        Some(Comparison {
            components: 102,
            uncompared: 0,
            uncompared_systems: vec![],
        })
    );
}

#[tokio::test]
async fn a_package_of_a_type_no_ecosystem_orders_counts_as_not_compared() {
    let kinds = vec![
        of("npm", None, 4),
        of("rpm", Some("rocky-9.0"), 157),
        of("golang", None, 30),
    ];

    assert_eq!(
        compared(kinds, EVERY_ONE).await,
        Some(Comparison {
            components: 191,
            uncompared: 187,
            uncompared_systems: vec!["Go".to_owned(), "Rocky Linux".to_owned()],
        })
    );
}

#[tokio::test]
async fn an_ubuntu_package_is_not_compared_with_debian_s_advisories() {
    let ubuntu = vec![of("deb", Some("ubuntu-22"), 101)];

    assert_eq!(uncompared(ubuntu, EVERY_ONE).await, Some(101));
}

#[tokio::test]
async fn a_wolfi_package_is_not_compared_with_alpine_s_advisories() {
    let wolfi = vec![of("apk", Some("wolfi-3.22"), 19)];

    assert_eq!(uncompared(wolfi, EVERY_ONE).await, Some(19));
}

#[tokio::test]
async fn a_package_whose_ecosystem_s_advisories_are_not_loaded_counts_as_not_compared() {
    let kinds = vec![of("deb", Some("debian-12"), 90), of("npm", None, 4)];

    assert_eq!(uncompared(kinds, Holding(&["Debian:12"])).await, Some(4));
}

#[tokio::test]
async fn a_package_of_a_release_no_advisory_names_counts_as_not_compared() {
    let kinds = vec![of("deb", Some("debian-7"), 80)];

    assert_eq!(uncompared(kinds, EVERY_ONE).await, Some(80));
}

#[tokio::test]
async fn an_artefact_nothing_is_recorded_of_says_nothing_of_its_comparison() {
    assert_eq!(compared(Vec::new(), EVERY_ONE).await, None);
}

async fn systems(kinds: Vec<PackageKind>, ecosystems: Holding) -> Vec<String> {
    let comparison = compared(kinds, ecosystems).await;
    comparison.expect("components").uncompared_systems
}

#[tokio::test]
async fn names_each_distribution_whose_packages_were_not_compared_once() {
    let kinds = vec![
        of("deb", Some("ubuntu-22.04"), 100),
        of("deb", Some("ubuntu"), 1),
        of("apk", Some("wolfi-20230201"), 19),
        of("rpm", Some("opensuse-leap-15.5"), 40),
    ];

    assert_eq!(
        systems(kinds, EVERY_ONE).await,
        ["Ubuntu", "Wolfi", "openSUSE Leap"]
    );
}

#[tokio::test]
async fn names_the_release_of_a_distribution_whose_other_releases_have_advisories() {
    let kinds = vec![
        of("deb", Some("debian-7"), 80),
        of("apk", Some("alpine-3.99.1"), 9),
    ];

    assert_eq!(systems(kinds, EVERY_ONE).await, ["Alpine 3.99", "Debian 7"]);
}

#[tokio::test]
async fn names_an_ecosystem_whose_advisories_are_not_loaded() {
    let kinds = vec![of("npm", None, 4), of("maven", None, 1)];

    assert_eq!(systems(kinds, Holding(&[])).await, ["Maven", "npm"]);
}

#[tokio::test]
async fn counts_what_it_knows_no_name_for_without_naming_it() {
    let kinds = vec![of("rpm", Some("olympus-1"), 12), of("deb", None, 3)];

    assert_eq!(
        compared(kinds, EVERY_ONE).await,
        Some(Comparison {
            components: 15,
            uncompared: 15,
            uncompared_systems: vec![],
        })
    );
}

#[tokio::test]
async fn counts_a_page_of_artefacts_in_the_order_asked() {
    let comparison = ComponentComparison {
        kinds: MadeOf(HashMap::from([
            ("sha256:npm".to_owned(), vec![of("npm", None, 4)]),
            (
                "sha256:wolfi".to_owned(),
                vec![of("apk", Some("wolfi-20230201"), 19)],
            ),
        ])),
        ecosystems: EVERY_ONE,
    };
    let page = ["sha256:wolfi", "sha256:never-composed", "sha256:npm"].map(str::to_owned);

    let uncompared = comparison.uncompared_among(&page).await;

    assert_eq!(uncompared.expect("the page is readable"), [19, 0, 0]);
}
