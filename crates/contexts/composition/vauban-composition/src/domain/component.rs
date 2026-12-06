use std::fmt::Write;

use super::Distribution;
use crate::contract::Licence;

/// The purl type of an operating-system package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageType {
    Deb,
    Apk,
    Rpm,
    Golang,
    Cargo,
    Npm,
    Maven,
}

impl PackageType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Apk => "apk",
            Self::Rpm => "rpm",
            Self::Golang => "golang",
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::Maven => "maven",
        }
    }

    /// An operating-system package is named by the distribution that ships it.
    pub fn is_distributed(self) -> bool {
        matches!(self, Self::Deb | Self::Apk | Self::Rpm)
    }
}

/// A package, identified by its purl: the same package in two images is the same component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub package_type: PackageType,
    pub namespace: Option<String>,
    pub name: String,
    /// As the ecosystem compares it, epoch included.
    pub version: String,
    pub architecture: Option<String>,
    pub distro: Option<String>,
    pub licence: Licence,
    /// The source package it was built from, when it names one other than itself.
    pub source: Option<String>,
}

/// A package as its database records it, before the image's distribution is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub package_type: PackageType,
    pub namespace: Option<String>,
    pub name: String,
    pub version: String,
    pub architecture: Option<String>,
    pub licence: Licence,
    pub source: Option<String>,
}

impl Package {
    /// The source package a database declares, by name alone, when it is not the package itself.
    pub fn source_named(declared: Option<&str>, name: &str) -> Option<String> {
        declared
            .and_then(|declared| declared.split_whitespace().next())
            .filter(|source| *source != name)
            .map(str::to_owned)
    }
}

impl Component {
    pub fn of(package: Package, distribution: Option<&Distribution>) -> Self {
        let distribution = distribution.filter(|_| package.package_type.is_distributed());
        Self {
            package_type: package.package_type,
            namespace: package
                .namespace
                .or_else(|| distribution.map(|distribution| distribution.id.clone())),
            name: package.name,
            version: package.version,
            architecture: package.architecture,
            distro: distribution.and_then(Distribution::release),
            licence: package.licence,
            source: package.source,
        }
    }

    /// The package-url specification's canonical form; an rpm epoch is the `epoch` qualifier.
    pub fn purl(&self) -> String {
        let (epoch, version) = self.split_rpm_epoch();
        let mut purl = format!("pkg:{}/", self.package_type.as_str());
        if let Some(namespace) = &self.namespace {
            for segment in namespace.split('/') {
                write!(purl, "{}/", encode(segment)).expect("writing to a string");
            }
        }
        write!(purl, "{}@{}", encode(&self.name), encode(version)).expect("writing to a string");
        let qualifiers: Vec<String> = [
            ("arch", self.architecture.as_deref()),
            ("distro", self.distro.as_deref()),
            ("epoch", epoch),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| format!("{key}={}", encode(value))))
        .collect();
        if !qualifiers.is_empty() {
            write!(purl, "?{}", qualifiers.join("&")).expect("writing to a string");
        }
        purl
    }

    fn split_rpm_epoch(&self) -> (Option<&str>, &str) {
        if self.package_type != PackageType::Rpm {
            return (None, &self.version);
        }
        match self.version.split_once(':') {
            Some(("0", version)) => (None, version),
            Some((epoch, version)) => (Some(epoch), version),
            None => (None, &self.version),
        }
    }
}

/// Percent-encodes all but the characters the purl specification leaves bare.
fn encode(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b':' => {
                encoded.push(byte as char)
            }
            other => write!(encoded, "%{other:02X}").expect("writing to a string"),
        }
    }
    encoded
}
