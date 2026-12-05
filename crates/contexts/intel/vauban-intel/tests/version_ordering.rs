use std::cmp::Ordering;

use vauban_intel::domain::PackageEcosystem;

fn disagreements(ecosystem: PackageEcosystem, vectors: &str) -> Vec<String> {
    vectors
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (left, operator, right) = (parts.next()?, parts.next()?, parts.next()?);
            let expected = match operator {
                "<" => Ordering::Less,
                "=" => Ordering::Equal,
                ">" => Ordering::Greater,
                _ => return Some(format!("unreadable vector: {line}")),
            };
            let actual = ecosystem.compare_versions(left, right);
            let reversed = ecosystem.compare_versions(right, left);
            (actual != expected || reversed != expected.reverse())
                .then(|| format!("{line}  — got {actual:?}, reversed {reversed:?}"))
        })
        .collect()
}

#[test]
fn alpine_orders_versions_as_apk_does() {
    let vectors = include_str!("version_vectors/alpine-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Alpine, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn debian_orders_versions_as_dpkg_does() {
    let vectors = include_str!("version_vectors/debian-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Debian, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn maven_orders_versions_as_comparable_version_does() {
    let vectors = include_str!("version_vectors/maven-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Maven, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn npm_orders_versions_by_semver_precedence() {
    let vectors = include_str!("version_vectors/semver-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Npm, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn red_hat_orders_versions_as_rpm_does() {
    let vectors = include_str!("version_vectors/redhat-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::RedHat, vectors),
        Vec::<String>::new()
    );
}
