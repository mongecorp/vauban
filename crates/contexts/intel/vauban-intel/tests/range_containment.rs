use vauban_intel::domain::PackageEcosystem::{Debian, Npm};

#[test]
fn affects_a_version_between_introduced_and_the_fix() {
    assert!(Npm.is_affected("1.3.0", "1.2.0", Some("1.4.7")));
}

#[test]
fn affects_the_introduced_version_itself() {
    assert!(Npm.is_affected("1.2.0", "1.2.0", Some("1.4.7")));
}

#[test]
fn spares_the_fixed_version() {
    assert!(!Npm.is_affected("1.4.7", "1.2.0", Some("1.4.7")));
}

#[test]
fn spares_a_version_before_introduced() {
    assert!(!Npm.is_affected("1.1.9", "1.2.0", Some("1.4.7")));
}

#[test]
fn introduced_zero_affects_every_version_before_the_fix() {
    assert!(Debian.is_affected("0:0~rc1", "0", Some("1.0-1")));
}

#[test]
fn an_absent_fix_affects_every_later_version() {
    assert!(Npm.is_affected("99.0.0", "1.2.0", None));
}

#[test]
fn compares_by_the_ecosystem_order_and_not_by_the_characters() {
    assert!(!Npm.is_affected("1.10.0", "1.2.0", Some("1.9.0")));
}
