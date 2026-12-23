//! What the air-gap suite signs with, made offline: a trusted root of the suite's own, a keyless
//! signature over one manifest by a signer that root knows, and one over another manifest by a
//! signer it does not; and, by the known signer, one over each further manifest, named after it.
//! Run bare, as `cargo test` runs it, it writes nothing.
//!
//! `cargo test -p vauban-provenance --test airgap-fixtures -- <into> <signed> <signed-by-a-stranger> [<x.manifest.json>…]`

#[allow(dead_code)]
#[path = "../it/own_sigstore.rs"]
mod own_sigstore;

use std::path::Path;

use own_sigstore::{CERTIFIED_FROM, OwnSigstore};

/// When the signatures are logged: an hour into the certificates' validity.
const LOGGED_AT: i64 = CERTIFIED_FROM + 3600;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [into, signed, signed_by_a_stranger, more @ ..] = arguments.as_slice() else {
        return;
    };
    let (suite, stranger) = (OwnSigstore::new(), OwnSigstore::new());
    let into = Path::new(into);
    write(&into.join("trusted_root.json"), &suite.trusted_root());
    write(
        &into.join("signed.bundle.json"),
        &suite.signed(&read(signed), LOGGED_AT),
    );
    write(
        &into.join("signed-by-a-stranger.bundle.json"),
        &stranger.signed(&read(signed_by_a_stranger), LOGGED_AT),
    );
    for manifest in more {
        let name = Path::new(manifest)
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".manifest.json"))
            .expect("a further manifest is named <name>.manifest.json");
        write(
            &into.join(format!("{name}.bundle.json")),
            &suite.signed(&read(manifest), LOGGED_AT),
        );
    }
    let signer = OwnSigstore::signer();
    println!("{} {}", signer.identity, signer.issuer);
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).expect("the manifest to sign is readable")
}

fn write(path: &Path, content: &[u8]) {
    std::fs::write(path, content).expect("the fixture is writable");
}
