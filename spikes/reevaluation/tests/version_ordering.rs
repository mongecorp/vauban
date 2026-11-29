//! SAD §10.3 proof 1: the comparators agree with published version-ordering vectors.

use std::cmp::Ordering;
use std::path::PathBuf;

use reevaluation_spike::version::Ecosystem;

fn vectors_directory() -> PathBuf {
    std::env::var_os("VERSION_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors"))
}

fn disagreements(ecosystem: Ecosystem, file: &str) -> Vec<String> {
    let path = vectors_directory().join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{} is missing — run `just spike-vectors`: {error}",
            path.display()
        )
    });
    text.lines()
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
            let actual = ecosystem.compare(left, right);
            let reverse = ecosystem.compare(right, left);
            (actual != expected || reverse != expected.reverse())
                .then(|| format!("{line}  — got {actual:?}, reversed {reverse:?}"))
        })
        .collect()
}

#[test]
fn alpine_orders_versions_as_apk_does() {
    assert_eq!(
        disagreements(Ecosystem::Alpine, "alpine-versions.txt"),
        Vec::<String>::new()
    );
}

#[test]
fn debian_orders_versions_as_dpkg_does() {
    assert_eq!(
        disagreements(Ecosystem::Debian, "debian-versions.txt"),
        Vec::<String>::new()
    );
}

#[test]
fn maven_orders_versions_as_comparable_version_does() {
    assert_eq!(
        disagreements(Ecosystem::Maven, "maven-versions.txt"),
        Vec::<String>::new()
    );
}

#[test]
fn npm_orders_versions_by_semver_precedence() {
    assert_eq!(
        disagreements(Ecosystem::Npm, "semver-versions.txt"),
        Vec::<String>::new()
    );
}

#[test]
fn red_hat_orders_versions_as_rpm_does() {
    assert_eq!(
        disagreements(Ecosystem::RedHat, "redhat-versions.txt"),
        Vec::<String>::new()
    );
}
