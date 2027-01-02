use std::cmp::Ordering;

use vauban_composition::contract::{Component, PackageName};

use super::{AdvisoryRange, PackageEcosystem, UpperBound};

/// A component as candidate selection returns it: its purl's parts, the release from `distro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub purl_type: String,
    pub namespace: Option<String>,
    pub name: String,
    /// As the ecosystem compares it, epoch included.
    pub version: String,
    /// `<distribution>-<VERSION_ID>`, as the purl's `distro` qualifier reads.
    pub distro: Option<String>,
    /// The source package a distribution binary was built from, where composition knows it.
    pub source: Option<String>,
}

/// The ecosystems a comparator orders: OSV's family name, its ordering, the purl type.
const ECOSYSTEMS: [(&str, PackageEcosystem, &str); 5] = [
    ("Debian", PackageEcosystem::Debian, "deb"),
    ("Alpine", PackageEcosystem::Alpine, "apk"),
    ("npm", PackageEcosystem::Npm, "npm"),
    ("Maven", PackageEcosystem::Maven, "maven"),
    ("crates.io", PackageEcosystem::Cargo, "cargo"),
];

impl From<&Component> for Candidate {
    fn from(component: &Component) -> Self {
        Self {
            purl_type: component.purl_type.clone(),
            namespace: component.namespace.clone(),
            name: component.name.clone(),
            version: component.version.clone(),
            distro: qualifier(&component.purl, "distro"),
            source: component.source.clone(),
        }
    }
}

impl Candidate {
    /// The candidate a component with the claimed `purl` would make; none for what names no
    /// package and version.
    pub fn claimed(purl: &str) -> Option<Self> {
        let identity = purl.split(['?', '#']).next()?;
        let (path, version) = identity.strip_prefix("pkg:")?.rsplit_once('@')?;
        let mut segments: Vec<String> = path.split('/').map(decoded).collect();
        let name = segments.pop().filter(|name| !name.is_empty())?;
        let purl_type = segments.first()?.to_lowercase();
        let namespace = (segments.len() > 1).then(|| segments[1..].join("/"));
        let source = qualifier(purl, "upstream").map(|upstream| {
            let upstream = decoded(&upstream);
            upstream.split('@').next().unwrap_or_default().to_owned()
        });
        let version = decoded(version);
        let epoch =
            qualifier(purl, "epoch").filter(|_| purl_type == "deb" && !version.contains(':'));
        let distro = qualifier(purl, "distro")
            .map(|distro| release_as_keyed(&purl_type, namespace.as_deref(), &decoded(&distro)));
        Some(Self {
            version: epoch.map_or(version.clone(), |epoch| format!("{epoch}:{version}")),
            purl_type,
            namespace,
            name,
            distro,
            source,
        })
    }

    /// Whether it is a distribution's binary package whose purl does not say which source package
    /// it was built from, so the advisories filed under that source may be missed.
    pub fn is_without_its_source(&self) -> bool {
        matches!(self.purl_type.as_str(), "deb" | "apk") && self.source.is_none()
    }

    /// The `(ecosystem, package)` its advisory ranges are filed under, as OSV names them.
    pub fn advisory_key(&self) -> Option<(String, String)> {
        let (_, ordering, _) = ordered(&self.purl_type)?;
        let ecosystem = ecosystem_of(&self.purl_type, self.distro.as_deref())?;
        Some((ecosystem, package_name(ordering, self)))
    }
}

/// The ecosystem OSV files a package's advisories under, by its purl's type and `distro`: none
/// where no comparator orders it, or for another distribution than the one they are filed for.
pub fn ecosystem_of(purl_type: &str, distro: Option<&str>) -> Option<String> {
    let (family, ordering, _) = ordered(purl_type)?;
    Some(match ordering {
        PackageEcosystem::Debian => format!("{family}:{}", release_of("debian", distro?)?),
        PackageEcosystem::Alpine => {
            format!("{family}:v{}", major_minor(release_of("alpine", distro?)?))
        }
        _ => family.to_owned(),
    })
}

fn ordered(purl_type: &str) -> Option<(&'static str, PackageEcosystem, &'static str)> {
    ECOSYSTEMS
        .into_iter()
        .find(|(_, _, named)| *named == purl_type)
}

/// The release `distro` names, only where it is a number and of `distribution`.
fn release_of<'a>(distribution: &str, distro: &'a str) -> Option<&'a str> {
    let release = distro.strip_prefix(distribution)?.strip_prefix('-')?;
    release
        .starts_with(|first: char| first.is_ascii_digit())
        .then_some(release)
}

impl AdvisoryRange {
    /// Range containment, per ecosystem: never decided on the characters alone, and never
    /// spared where the versions cannot be ordered.
    pub fn affects(&self, candidate: &Candidate) -> bool {
        let Some(ordering) = self.ordering() else {
            return false;
        };
        candidate
            .advisory_key()
            .is_some_and(|(ecosystem, package)| {
                ecosystem == self.ecosystem && package == self.package
            })
            && self.contains(ordering, &candidate.version)
    }

    /// Whether it holds any of `versions` of the package it is filed under, as matching decides
    /// it for a component of that package.
    pub fn affects_any(&self, versions: &[String]) -> bool {
        let Some(package) = package_named(&self.ecosystem, &self.package) else {
            return false;
        };
        versions.iter().any(|version| {
            self.affects(&Candidate {
                purl_type: package.purl_type.clone(),
                namespace: package.namespace.clone(),
                name: package.name.clone(),
                version: version.clone(),
                distro: None,
                source: None,
            })
        })
    }

    /// Whether the candidate's version and the range's bounds are all ones its ecosystem orders.
    pub fn compares(&self, candidate: &Candidate) -> bool {
        self.ordering()
            .is_some_and(|ordering| self.orders(ordering, &candidate.version))
    }

    /// Between two ranges of one advisory holding the candidate, which its finding is read from
    /// first: one that compares its version, then the later fix as the ecosystem orders it.
    pub fn reads_before(&self, other: &AdvisoryRange, candidate: &Candidate) -> Ordering {
        other
            .compares(candidate)
            .cmp(&self.compares(candidate))
            .then_with(|| {
                later_fix_first(
                    self.ordering(),
                    self.upper.fixed_version(),
                    other.upper.fixed_version(),
                )
            })
    }

    fn ordering(&self) -> Option<PackageEcosystem> {
        let family = self.ecosystem.split(':').next().unwrap_or_default();
        ECOSYSTEMS
            .into_iter()
            .find(|(name, _, _)| *name == family)
            .map(|(_, ordering, _)| ordering)
    }

    fn orders(&self, ordering: PackageEcosystem, version: &str) -> bool {
        let introduced = (self.introduced != "0").then_some(self.introduced.as_str());
        let upper = match &self.upper {
            UpperBound::Fixed(bound) | UpperBound::LastAffected(bound) => Some(bound.as_str()),
            UpperBound::Open => None,
        };
        ordering.is_orderable(version)
            && [introduced, upper]
                .into_iter()
                .flatten()
                .all(|bound| is_bound_orderable(ordering, bound))
    }

    /// Whether the range holds `version`: spared only by a bound that orders it out, so a version
    /// that cannot be ordered is held, and so is one only a bound that cannot be ordered would spare.
    fn contains(&self, ordering: PackageEcosystem, version: &str) -> bool {
        if !ordering.is_orderable(version) {
            return true;
        }
        let orders_out = |bound: &str, spares: fn(Ordering) -> bool| {
            is_bound_orderable(ordering, bound) && spares(ordering.compare_versions(version, bound))
        };
        let is_before_the_start =
            self.introduced != "0" && orders_out(&self.introduced, Ordering::is_lt);
        let is_past_the_end = match &self.upper {
            UpperBound::Fixed(fixed) => orders_out(fixed, Ordering::is_ge),
            UpperBound::LastAffected(last) => orders_out(last, Ordering::is_gt),
            UpperBound::Open => false,
        };
        !is_before_the_start && !is_past_the_end
    }
}

/// A fix the ecosystem orders before one it does not, and either before none; among fixes it
/// orders, the later first, then by their characters; among the others, by their characters.
fn later_fix_first(
    ordering: Option<PackageEcosystem>,
    one: Option<&str>,
    other: Option<&str>,
) -> Ordering {
    let rank = |fix: Option<&str>| match fix {
        Some(fix) if ordering.is_some_and(|ordering| is_bound_orderable(ordering, fix)) => 0,
        Some(_) => 1,
        None => 2,
    };
    let in_rank = match (ordering, one, other) {
        (Some(ordering), Some(one), Some(other))
            if rank(Some(one)) == 0 && rank(Some(other)) == 0 =>
        {
            ordering.compare_versions(other, one)
        }
        _ => Ordering::Equal,
    };
    rank(one)
        .cmp(&rank(other))
        .then(in_rank)
        .then_with(|| other.cmp(&one))
}

/// Whether an advisory's `bound` can be ordered: for npm and Cargo, one that states only its major, or its
/// major and minor, is read with the missing parts at zero, as `1.2` for `1.2.0`.
fn is_bound_orderable(ordering: PackageEcosystem, bound: &str) -> bool {
    if !matches!(ordering, PackageEcosystem::Npm | PackageEcosystem::Cargo) {
        return ordering.is_orderable(bound);
    }
    let parts = bound.split('.').count();
    let padded = match parts {
        1 => format!("{bound}.0.0"),
        2 => format!("{bound}.0"),
        _ => bound.to_owned(),
    };
    ordering.is_orderable(&padded)
}

/// Alpine names a release `v<major>.<minor>`; its os-release says `3.19.1`.
pub(super) fn major_minor(version: &str) -> String {
    version.splitn(3, '.').take(2).collect::<Vec<_>>().join(".")
}

/// The package's name as OSV writes it: `group:artifact` for Maven, `@scope/name` for npm, and a
/// distribution binary's source package where composition knows it.
/// The package an advisory's `(ecosystem, package)` key names, as purls name it; none for an
/// ecosystem no comparator orders.
pub fn package_named(ecosystem: &str, package: &str) -> Option<PackageName> {
    let family = ecosystem.split(':').next().unwrap_or_default();
    let (_, ordering, purl_type) = ECOSYSTEMS
        .into_iter()
        .find(|(name, _, _)| *name == family)?;
    let (namespace, name) = match ordering {
        PackageEcosystem::Npm => package
            .split_once('/')
            .map_or((None, package), |(scope, name)| (Some(scope), name)),
        PackageEcosystem::Maven => package
            .split_once(':')
            .map_or((None, package), |(group, artifact)| (Some(group), artifact)),
        _ => (None, package),
    };
    Some(PackageName {
        purl_type: purl_type.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
    })
}

fn package_name(ordering: PackageEcosystem, candidate: &Candidate) -> String {
    match (ordering, &candidate.namespace) {
        (PackageEcosystem::Maven, Some(group)) => format!("{group}:{}", candidate.name),
        (PackageEcosystem::Npm, Some(scope)) => format!("{scope}/{}", candidate.name),
        (PackageEcosystem::Debian | PackageEcosystem::Alpine, _) => {
            candidate.source.as_ref().unwrap_or(&candidate.name).clone()
        }
        _ => candidate.name.clone(),
    }
}

fn qualifier(purl: &str, key: &str) -> Option<String> {
    let (_, qualifiers) = purl.split_once('?')?;
    qualifiers
        .split('&')
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))
        .map(str::to_owned)
}

/// A claimed `distro` as composition writes one: `<family>-<release>`, a Debian point release as its
/// major release, an Alpine release stated alone as Alpine's.
fn release_as_keyed(purl_type: &str, namespace: Option<&str>, distro: &str) -> String {
    let distro = match (purl_type, namespace) {
        ("apk", Some("alpine")) if !distro.contains('-') => format!("alpine-{distro}"),
        _ => distro.to_owned(),
    };
    match distro.split_once('-') {
        Some(("debian", release)) if purl_type == "deb" => {
            format!("debian-{}", release.split('.').next().unwrap_or(release))
        }
        _ => distro,
    }
}

/// `text` with each `%XX` it holds read as the byte it stands for.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut read = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                read.push(byte);
                at += 3;
            }
            None => {
                read.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&read).into_owned()
}
