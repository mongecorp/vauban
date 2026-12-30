//! The files that name application packages: npm's `package.json`, Java archives and a crate's
//! `Cargo.toml`.
#![no_main]

use std::io::{Cursor, Write};

use libfuzzer_sys::fuzz_target;
use vauban_composition::domain::LanguageManifest;
use zip::write::{SimpleFileOptions, ZipWriter};

const MOST_INFLATED: u64 = 1 << 20;
const NAMING_A_JAR: [&str; 2] = [
    "META-INF/MANIFEST.MF",
    "META-INF/maven/group/library/pom.properties",
];

fuzz_target!(|contents: &[u8]| {
    let _ = LanguageManifest::NpmPackage.read("package/package.json", contents, MOST_INFLATED);
    let _ = LanguageManifest::JavaArchive.read("app/library.jar", contents, MOST_INFLATED);
    let _ = LanguageManifest::Crate.read("pad-1.0.0/Cargo.toml", contents, MOST_INFLATED);
    let _ = LanguageManifest::JavaArchive.read(
        "app/library.jar",
        &jar_named_by(contents),
        MOST_INFLATED,
    );
});

/// A jar that opens, so the bytes reach the readers of what names it.
fn jar_named_by(contents: &[u8]) -> Vec<u8> {
    let mut jar = ZipWriter::new(Cursor::new(Vec::new()));
    for name in NAMING_A_JAR {
        jar.start_file(name, SimpleFileOptions::default())
            .expect("a new entry starts");
        jar.write_all(contents).expect("memory is written to");
    }
    jar.finish().expect("memory is written to").into_inner()
}
