use super::matching::major_minor;

/// What people call each distribution, by the `ID` its os-release states.
const DISTRIBUTIONS: [(&str, &str); 19] = [
    ("almalinux", "AlmaLinux"),
    ("alpine", "Alpine"),
    ("amzn", "Amazon Linux"),
    ("azurelinux", "Azure Linux"),
    ("centos", "CentOS"),
    ("chainguard", "Chainguard"),
    ("debian", "Debian"),
    ("fedora", "Fedora"),
    ("mariner", "Azure Linux"),
    ("ol", "Oracle Linux"),
    ("opensuse-leap", "openSUSE Leap"),
    ("opensuse-tumbleweed", "openSUSE Tumbleweed"),
    ("photon", "Photon OS"),
    ("raspbian", "Raspberry Pi OS"),
    ("rhel", "Red Hat Enterprise Linux"),
    ("rocky", "Rocky Linux"),
    ("sles", "SUSE Linux Enterprise Server"),
    ("ubuntu", "Ubuntu"),
    ("wolfi", "Wolfi"),
];

/// What people call where a package comes from, by its purl's type and `distro`; none where Vauban
/// knows no name for it. Debian and Alpine are named with their release, as their advisories are
/// held release by release.
pub fn system_of(purl_type: &str, distro: Option<&str>) -> Option<String> {
    match purl_type {
        "npm" => Some("npm".to_owned()),
        "maven" => Some("Maven".to_owned()),
        "golang" => Some("Go".to_owned()),
        "cargo" => Some("Rust".to_owned()),
        _ => distribution(distro?),
    }
}

fn distribution(distro: &str) -> Option<String> {
    let (id, name, release) = DISTRIBUTIONS.iter().find_map(|(id, name)| {
        let release = distro.strip_prefix(id)?;
        (release.is_empty() || release.starts_with('-'))
            .then(|| (*id, *name, release.trim_start_matches('-')))
    })?;
    let release = match id {
        "debian" => release.to_owned(),
        "alpine" => major_minor(release),
        _ => String::new(),
    };
    Some(format!("{name} {release}").trim_end().to_owned())
}
