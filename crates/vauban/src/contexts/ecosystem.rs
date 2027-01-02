//! The npm, Maven and Cargo protocols, answered from the registry.

use std::time::Duration;

use axum::Router;
use vauban_ecosystem::infrastructure::feed_advisories::FeedAdvisories;
use vauban_ecosystem::infrastructure::http::cargo::Cargo;
use vauban_ecosystem::infrastructure::http::maven::Maven;
use vauban_ecosystem::infrastructure::http::npm::Npm;
use vauban_ecosystem::infrastructure::http::{cargo, maven, npm};
use vauban_identity::infrastructure::http::TrustedProxies;
use vauban_identity::infrastructure::postgres::{
    PostgresAuditNames, PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::TokenBasicCredentials;
use vauban_intel::application::AdvisoriesAffecting;
use vauban_intel::infrastructure::postgres::PostgresFiledAdvisories;
use vauban_memory_budget::MemoryBudget;
use vauban_public_origin::PublicOrigin;
use vauban_registry::application::{
    CrateDownload, DownloadPlaces, IndexReading, LARGEST_MAVEN_FILE, MavenDeployment,
    MavenDownload, MavenPullThrough, PackageDeprecation, PackageDownload, PackagePublication,
    PackageReading, PackageTagging, WITHDRAWAL_WINDOW,
};
use vauban_registry::infrastructure::cargo_upstream::HttpCrateUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresIndexFiles, PostgresMavenFiles, PostgresPackageVersions, PostgresRemoteMavenVersions,
    PostgresRepositories,
};

use crate::cargo_repositories::{
    RegistryCargoCrates, RegistryCargoIndex, RegistryCargoRepositories,
};
use crate::contexts::authorising;
use crate::contexts::registry::NpmUpstreamSettings;
use crate::contexts::registry::protocols::Protocols;
use crate::maven_repositories::{
    RegistryMavenDeployments, RegistryMavenDownloads, RegistryMavenRepositories,
};
use crate::npm_repositories::{RegistryNpmPackages, RegistryNpmRepositories};
use crate::reads_in_time::answering_reads_in_time;

/// How long an index file kept from an upstream is served before the upstream is asked again, as long
/// as crates.io lets a cache keep one.
const INDEX_FILE_FRESH_FOR: Duration = Duration::from_secs(600);

pub fn npm_protocol(
    shared: &Protocols,
    upstream: &NpmUpstreamSettings,
    places: DownloadPlaces,
    memory: MemoryBudget,
    origin: PublicOrigin,
) -> Result<Router, Box<dyn std::error::Error>> {
    let pool = &shared.pool;
    let pull_through = upstream.pull_through(pool, places, memory.clone())?;
    let packages = RegistryNpmPackages {
        publication: PackagePublication {
            repositories: PostgresRepositories::new(pool.clone()),
            access: shared.access(),
            store: shared.cache.clone(),
            versions: PostgresPackageVersions::new(pool.clone()),
            trail: shared.trail(),
        },
        reading: PackageReading {
            repositories: PostgresRepositories::new(pool.clone()),
            access: shared.access(),
            versions: PostgresPackageVersions::new(pool.clone()),
            pull_through: pull_through.clone(),
        },
        download: PackageDownload {
            repositories: PostgresRepositories::new(pool.clone()),
            access: shared.access(),
            versions: PostgresPackageVersions::new(pool.clone()),
            store: shared.cache.clone(),
            enforcement: shared.enforcement.clone(),
            pull_through,
            trail: shared.trail(),
        },
        tagging: PackageTagging {
            repositories: PostgresRepositories::new(pool.clone()),
            access: shared.access(),
            versions: PostgresPackageVersions::new(pool.clone()),
            trail: shared.trail(),
        },
        deprecation: PackageDeprecation {
            repositories: PostgresRepositories::new(pool.clone()),
            access: shared.access(),
            versions: PostgresPackageVersions::new(pool.clone()),
            trail: shared.trail(),
        },
    };
    let npm = Npm::new(
        shared.bearers(),
        PostgresAuditNames::new(pool.clone()),
        RegistryNpmRepositories::new(PostgresRepositories::new(pool.clone()), authorising(pool)),
        packages,
        FeedAdvisories::new(AdvisoriesAffecting::new(PostgresFiledAdvisories::new(
            pool.clone(),
        ))),
    );
    let npm = npm::router(npm.reached_through(origin).within(memory));
    Ok(answering_reads_in_time(npm))
}

pub fn cargo_protocol(shared: &Protocols, memory: MemoryBudget, origin: PublicOrigin) -> Router {
    let pool = &shared.pool;
    let repositories =
        RegistryCargoRepositories::new(PostgresRepositories::new(pool.clone()), authorising(pool));
    let index = || IndexReading {
        repositories: PostgresRepositories::new(pool.clone()),
        access: shared.access(),
        upstream: HttpCrateUpstream::default().within(memory.clone()),
        index_files: PostgresIndexFiles::new(pool.clone(), memory.clone()),
        fresh_for: INDEX_FILE_FRESH_FOR,
    };
    let crates = RegistryCargoCrates(CrateDownload {
        index: index(),
        versions: PostgresPackageVersions::new(pool.clone()),
        store: shared.cache.clone(),
        enforcement: shared.enforcement.clone(),
        trail: shared.trail(),
    });
    cargo::router(Cargo::new(
        shared.bearers(),
        repositories,
        RegistryCargoIndex(index()),
        crates,
        origin,
    ))
}

pub fn maven_protocol(shared: &Protocols, proxies: TrustedProxies, origin: PublicOrigin) -> Router {
    let pool = &shared.pool;
    maven::router(
        Maven::new(
            shared.bearers(),
            TokenBasicCredentials::new(
                PostgresTokens::new(pool.clone()),
                PostgresSignInThrottle::new(pool.clone()),
            ),
            RegistryMavenRepositories::new(
                PostgresRepositories::new(pool.clone()),
                authorising(pool),
            ),
            RegistryMavenDeployments(MavenDeployment {
                repositories: PostgresRepositories::new(pool.clone()),
                access: shared.access(),
                uploads: shared.cache.clone(),
                files: PostgresMavenFiles::new(pool.clone()),
                largest: LARGEST_MAVEN_FILE,
                withdrawal_window: WITHDRAWAL_WINDOW,
            }),
            RegistryMavenDownloads(MavenDownload {
                repositories: PostgresRepositories::new(pool.clone()),
                access: shared.access(),
                files: PostgresMavenFiles::new(pool.clone()),
                store: shared.cache.clone(),
                enforcement: shared.enforcement.clone(),
                pull_through: MavenPullThrough::new(
                    shared.upstream.clone(),
                    PostgresRemoteMavenVersions::new(pool.clone()),
                ),
                trail: shared.trail(),
            }),
        )
        .behind(proxies)
        .reached_through(origin),
    )
}
