//! The registry's declared repositories, as the Cargo protocol reads them.

use axum::body::Bytes;
use vauban_ecosystem::application::port::{
    CargoCrates, CargoIndex, CargoRepositories, CargoRepositoriesUnavailable, CargoRepository,
    CrateFile, CratesUnavailable, FoundCargoRepository,
};
use vauban_ecosystem::contract::{CrateName, Ecosystem};
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_policy_contract::{Enforcement, EvaluationStep, Undecided};
use vauban_registry::application::port::{
    AuditTrail, CrateUpstream, IndexFiles, PackageVersions, Repositories, RepositoryAccess,
    RepositoryReading,
};
use vauban_registry::application::{
    CrateDownload, Downloaded, IndexReading, PackageReadingUnavailable,
};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::contract::BlobStore;

/// The Cargo repositories the registry declared, as far as a caller may read them.
pub struct RegistryCargoRepositories<Z> {
    repositories: PostgresRepositories,
    reading: AuthorisedReading<Z>,
}

impl<Z> RegistryCargoRepositories<Z> {
    pub fn new(repositories: PostgresRepositories, authorisation: Z) -> Self {
        Self {
            repositories,
            reading: AuthorisedReading::new(authorisation),
        }
    }
}

impl<Z: Authorisation + Reach> CargoRepositories for RegistryCargoRepositories<Z> {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundCargoRepository>, CargoRepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.repositories.find(&name).await.map_err(unavailable)?;
        let Some(repository) = found.filter(|found| found.ecosystem() == Ecosystem::Cargo) else {
            return Ok(None);
        };
        let may_read = self
            .reading
            .may_read(caller, repository.authority())
            .await
            .map_err(unavailable)?;
        Ok(Some(match may_read {
            true => FoundCargoRepository::Readable(CargoRepository {
                name: name.to_string(),
            }),
            false => FoundCargoRepository::Unreadable,
        }))
    }
}

/// The index files of the registry's Cargo repositories.
pub struct RegistryCargoIndex<R, G, U, K>(pub IndexReading<R, G, U, K>);

impl<R, G, U, K> CargoIndex for RegistryCargoIndex<R, G, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    U: CrateUpstream,
    K: IndexFiles,
{
    async fn index_file(
        &self,
        caller: &Caller,
        repository: &CargoRepository,
        crate_name: &CrateName,
    ) -> Result<Option<Bytes>, CratesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| CratesUnavailable::Unavailable(Box::new(error)))?;
        self.0
            .index_file(caller, &repository, crate_name)
            .await
            .map_err(crates_unavailable)
    }
}

/// The crates of the registry's Cargo repositories.
pub struct RegistryCargoCrates<R, G, U, K, V, S, E, T>(pub CrateDownload<R, G, U, K, V, S, E, T>);

impl<R, G, U, K, V, S, E, T> CargoCrates for RegistryCargoCrates<R, G, U, K, V, S, E, T>
where
    R: Repositories,
    G: RepositoryAccess,
    U: CrateUpstream,
    K: IndexFiles,
    V: PackageVersions,
    S: BlobStore,
    E: Enforcement,
    T: AuditTrail,
{
    async fn crate_file(
        &self,
        caller: &Caller,
        repository: &CargoRepository,
        name: &str,
        version: &str,
    ) -> Result<CrateFile, CratesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| CratesUnavailable::Unavailable(Box::new(error)))?;
        let downloaded = self
            .0
            .crate_file(caller, &repository, name, version)
            .await
            .map_err(crates_unavailable)?;
        Ok(match downloaded {
            Downloaded::Served(blob) => CrateFile::Served {
                size: blob.size,
                content: blob.content,
            },
            Downloaded::Refused(refusal) => CrateFile::Refused {
                rule: refusal.rule,
                denial: refusal.reference.as_str().to_owned(),
                explanation: refusal.explanation.map(String::from),
            },
            Downloaded::Undecided(undecided) => match undecided {
                Undecided::BeingEvaluated => CrateFile::BeingEvaluated,
                Undecided::GivenUp(EvaluationStep::Composition) => CrateFile::CompositionGivenUp,
                Undecided::GivenUp(EvaluationStep::Matching) => CrateFile::MatchingGivenUp,
                Undecided::PolicyUnavailable => CrateFile::PolicyUnavailable,
            },
            Downloaded::NotKept => CrateFile::NotKept,
        })
    }
}

/// The registry's reading failure as Cargo is answered it: an upstream's apart from Vauban's own.
fn crates_unavailable(failed: PackageReadingUnavailable) -> CratesUnavailable {
    match failed {
        PackageReadingUnavailable::UpstreamFailed(upstream) => {
            CratesUnavailable::UpstreamFailed(upstream)
        }
        PackageReadingUnavailable::UpstreamLimited { retry_after } => {
            CratesUnavailable::UpstreamLimited { retry_after }
        }
        PackageReadingUnavailable::UpstreamTooLarge(upstream) => {
            CratesUnavailable::UpstreamFailed(Box::new(upstream))
        }
        PackageReadingUnavailable::PastQuota => CratesUnavailable::PastQuota,
        PackageReadingUnavailable::Unavailable(error) => CratesUnavailable::Unavailable(error),
    }
}

fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> CargoRepositoriesUnavailable {
    CargoRepositoriesUnavailable(Box::new(error))
}
