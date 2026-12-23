use vauban_intel::domain::PackageEcosystem;

fn ordered(ecosystem: PackageEcosystem, versions: &[&str]) -> Vec<String> {
    versions
        .iter()
        .filter(|version| ecosystem.is_orderable(version))
        .map(|version| (*version).to_owned())
        .collect()
}

fn unordered(ecosystem: PackageEcosystem, versions: &[&str]) -> Vec<String> {
    versions
        .iter()
        .filter(|version| !ecosystem.is_orderable(version))
        .map(|version| (*version).to_owned())
        .collect()
}

fn too_long() -> String {
    "1".repeat(257)
}

#[test]
fn npm_orders_every_version_semver_defines() {
    let versions = [
        "1.0.0",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-0.3.7",
        "1.0.0-x.7.z.92",
        "1.0.0-x-y-z.--",
        "1.0.0-alpha+001",
        "1.0.0+20130313144700",
        "1.0.0-beta+exp.sha.5114f85",
        "1.0.0+21AF26D3----117B344092BD",
        "v1.2.3",
    ];
    assert_eq!(
        unordered(PackageEcosystem::Npm, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn npm_cannot_order_a_version_semver_does_not_define() {
    let versions = [
        "",
        "1.2",
        "1.2.3.4",
        "01.1.1",
        "1.01.1",
        "1.0.0-01",
        "1.0.0-alpha..1",
        "1.0.0+",
        "1.0.0-alpha_beta",
        "latest",
        "^1.2.3",
        &too_long(),
    ];
    assert_eq!(
        ordered(PackageEcosystem::Npm, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn debian_orders_every_version_its_policy_defines() {
    let versions = [
        "1.0",
        "1:2.30-1",
        "2.30~rc1-1",
        "1.0+dfsg-2",
        "0.9.8-1ubuntu1",
        "1.2.3-1+deb12u1",
        "2:1.0-1-1",
        "1.0~",
    ];
    assert_eq!(
        unordered(PackageEcosystem::Debian, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn debian_cannot_order_a_version_its_policy_does_not_define() {
    let versions = [
        "",
        "a1.0",
        "1.0_beta",
        "x:1.0",
        ":1.0",
        "1:",
        "1.0-",
        "1.0-1_2",
        "1.0 1",
        "99999999999:1.0",
        &too_long(),
    ];
    assert_eq!(
        ordered(PackageEcosystem::Debian, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn alpine_orders_every_version_apk_validates() {
    let versions = [
        "1.0",
        "1.2.3-r0",
        "1.0_alpha1-r2",
        "2.5a-r0",
        "3.7.0_git20240101-r1",
        "1.0_rc1_p2-r10",
        "0.1",
    ];
    assert_eq!(
        unordered(PackageEcosystem::Alpine, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn alpine_cannot_order_a_version_apk_refuses() {
    let versions = [
        "",
        "1.0_foo",
        "1.0-1",
        "1.0 1",
        "1.0-r1_p",
        "0.8.21.r2",
        "1.0.",
        "a",
        "r1",
        "-r1",
        ".1",
        "1.0-r",
        "0.1_",
        "1.0-r1-r2",
        &too_long(),
    ];
    assert_eq!(
        ordered(PackageEcosystem::Alpine, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn red_hat_orders_every_version_rpm_packaging_allows() {
    let versions = [
        "1.0",
        "1.0-1.el9",
        "2:1.0-1.fc40",
        "1.0~rc1-1",
        "1.0^20240101git1234567-1",
        "1.0+git-1",
        "1_0-1",
    ];
    assert_eq!(
        unordered(PackageEcosystem::RedHat, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn red_hat_cannot_order_a_version_rpm_packaging_refuses() {
    let versions = [
        "",
        "1.0 1-1",
        "1.0#1-1",
        "1-0-1",
        "x:1.0-1",
        "1.0-",
        "-1",
        &too_long(),
    ];
    assert_eq!(
        ordered(PackageEcosystem::RedHat, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn maven_orders_every_version_a_pom_may_declare() {
    let versions = [
        "1.0",
        "1-SNAPSHOT",
        "1.0.0.RELEASE",
        "2.0-alpha-1",
        "1ga",
        "1.0.0-M1",
        "5.3.30_1",
        "1.0+build.1",
    ];
    assert_eq!(
        unordered(PackageEcosystem::Maven, &versions),
        Vec::<String>::new()
    );
}

#[test]
fn maven_cannot_order_a_version_a_pom_may_not_declare() {
    let versions = [
        "",
        "${project.version}",
        "1.0/2",
        "1.0:2",
        "1.0\\2",
        "1.0\"",
        "1.0<2",
        "1.0>2",
        "1.0|2",
        "1.0?",
        "1.0*",
        &too_long(),
    ];
    assert_eq!(
        ordered(PackageEcosystem::Maven, &versions),
        Vec::<String>::new()
    );
}
