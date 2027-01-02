//! The package databases of an image: dpkg's, apk's and RPM's, beside its `os-release`.
#![no_main]

use futures_executor::block_on;
use libfuzzer_sys::fuzz_target;
use vauban_composition::application::port::{
    ExtractComposition, LayerTraversal, RpmSqlite, TraversalError,
};
use vauban_composition::domain::{Extractor, PackageDatabases};
use vauban_storage::contract::Digest;

const DATABASES: [&str; 5] = [
    "var/lib/dpkg/status",
    "var/lib/dpkg/status.d/base",
    "lib/apk/db/installed",
    "usr/lib/sysimage/rpm/Packages.db",
    "var/lib/rpm/rpmdb.sqlite",
];

struct OneDatabase<'a> {
    path: &'a str,
    contents: &'a [u8],
}

impl LayerTraversal for OneDatabase<'_> {
    async fn traverse(&self, _: &[Digest]) -> Result<PackageDatabases, TraversalError> {
        let mut databases = PackageDatabases::default();
        databases.record(0, "etc/os-release".to_owned(), self.contents.to_vec());
        databases.record(0, self.path.to_owned(), self.contents.to_vec());
        Ok(databases)
    }

    async fn read_java_archive(&self, _: &Digest) -> Result<PackageDatabases, TraversalError> {
        Ok(PackageDatabases::default())
    }

    async fn read_npm_tarball(&self, _: &Digest) -> Result<PackageDatabases, TraversalError> {
        Ok(PackageDatabases::default())
    }

    async fn read_crate(&self, _: &Digest) -> Result<PackageDatabases, TraversalError> {
        Ok(PackageDatabases::default())
    }
}

/// Gives the whole file as one header, so the bytes reach the header's reader and not SQLite.
struct OneHeader;

impl RpmSqlite for OneHeader {
    fn header_blobs(&self, database: &[u8], _: Option<&[u8]>) -> Result<Vec<Vec<u8>>, String> {
        Ok(vec![database.to_vec()])
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Some((chosen, contents)) = bytes.split_first() else {
        return;
    };
    let path = DATABASES[usize::from(*chosen) % DATABASES.len()];
    let extractor = Extractor::new(OneDatabase { path, contents }, OneHeader);
    block_on(extractor.extract(&[Digest::from_sha256(&[0; 32])]))
        .expect("a traversal that never fails");
});
