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
}

impl AdvisoryRange {
    /// Range containment, per ecosystem (VADR-004): never decided on the characters alone.
    pub fn affects(&self, candidate: &Candidate) -> bool {
        let Some(ecosystem) = OsvEcosystem::parse(&self.ecosystem) else {
            return false;
        };
        ecosystem.purl_type() == candidate.purl_type
            && ecosystem.is_release_of(candidate.distro.as_deref())
            && self.package == ecosystem.package_name(candidate)
            && self.contains(ecosystem.ordering, &candidate.version)
    }

    fn contains(&self, ordering: PackageEcosystem, version: &str) -> bool {
        let is_introduced =
            self.introduced == "0" || ordering.compare_versions(version, &self.introduced).is_ge();
        let is_before_the_end = match &self.upper {
            UpperBound::Fixed(fixed) => ordering.compare_versions(version, fixed).is_lt(),
            UpperBound::LastAffected(last) => ordering.compare_versions(version, last).is_le(),
            UpperBound::Open => true,
        };
        is_introduced && is_before_the_end
    }
}

/// An ecosystem as OSV names it, `Debian:12`, read into its ordering and release.
struct OsvEcosystem<'a> {
    ordering: PackageEcosystem,
    release: Option<&'a str>,
}

impl<'a> OsvEcosystem<'a> {
    fn parse(name: &'a str) -> Option<Self> {
        let (family, release) = match name.split_once(':') {
            Some((family, release)) => (family, Some(release)),
            None => (name, None),
        };
        let ordering = match family {
            "Debian" => PackageEcosystem::Debian,
            "Alpine" => PackageEcosystem::Alpine,
            "npm" => PackageEcosystem::Npm,
            "Maven" => PackageEcosystem::Maven,
            _ => return None,
        };
        Some(Self { ordering, release })
    }

    fn purl_type(&self) -> &'static str {
        match self.ordering {
            PackageEcosystem::Debian => "deb",
            PackageEcosystem::Alpine => "apk",
            PackageEcosystem::RedHat => "rpm",
            PackageEcosystem::Npm => "npm",
            PackageEcosystem::Maven => "maven",
        }
    }

    /// A distribution advisory judges only the release it names; Alpine names `v<major>.<minor>`.
    fn is_release_of(&self, distro: Option<&str>) -> bool {
        let Some(release) = self.release else {
            return true;
        };
        let Some((_, version)) = distro.and_then(|distro| distro.split_once('-')) else {
            return false;
        };
        match self.ordering {
            PackageEcosystem::Alpine => {
                let major_minor: Vec<&str> = version.splitn(3, '.').take(2).collect();
                release.trim_start_matches('v') == major_minor.join(".")
            }
            _ => release == version,
        }
    }

    /// The package's name as OSV writes it: `group:artifact` for Maven, `@scope/name` for npm.
    fn package_name(&self, candidate: &Candidate) -> String {
        match (self.ordering, &candidate.namespace) {
            (PackageEcosystem::Maven, Some(group)) => format!("{group}:{}", candidate.name),
            (PackageEcosystem::Npm, Some(scope)) => format!("{scope}/{}", candidate.name),
            _ => candidate.name.clone(),
        }
    }
}
