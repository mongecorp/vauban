//! A component's purl follows the package-url specification for its type.

use vauban_composition::contract::Licence;
use vauban_composition::domain::{Component, PackageType};

fn rpm(version: &str) -> Component {
    Component {
        package_type: PackageType::Rpm,
        namespace: Some("fedora".to_owned()),
        name: "bash".to_owned(),
        version: version.to_owned(),
        architecture: Some("x86_64".to_owned()),
        distro: Some("fedora-42".to_owned()),
        licence: Licence::Undetermined,
        source: None,
    }
}

#[test]
fn an_rpm_epoch_is_the_epoch_qualifier() {
    assert_eq!(
        rpm("1:5.2.37-1.fc42").purl(),
        "pkg:rpm/fedora/bash@5.2.37-1.fc42?arch=x86_64&distro=fedora-42&epoch=1"
    );
}

#[test]
fn an_rpm_epoch_of_zero_is_left_out() {
    assert_eq!(
        rpm("0:5.2.37-1.fc42").purl(),
        "pkg:rpm/fedora/bash@5.2.37-1.fc42?arch=x86_64&distro=fedora-42"
    );
}
