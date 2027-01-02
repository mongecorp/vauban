use std::sync::Arc;

use tokio::io::AsyncReadExt;
use vauban_identity_contract::Caller;
use vauban_policy_contract::{Enforcement, PullDecision, Refusal, Undecided};
use vauban_storage::contract::{Blob, BlobStore, BlobUploads};

use super::deploy_maven_file::LARGEST_MAVEN_FILE;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::Action;

use super::port::{
    Access, AuditTrail, KeptUpstreamVersions, MavenFiles, MavenUpstream, MavenUpstreamError,
    RemoteMavenVersions, Repositories, RepositoryAccess,
};
use super::pull_through_maven_file::{
    MavenPullThrough, MavenPullThroughFailed, PulledFile, pull_through,
};
use super::pull_through_package::record;
use super::read_package_versions::{PackageReadingUnavailable, readable, unavailable};
use crate::domain::{
    ArtifactVersions, HeldSnapshotFile, KeptMavenFile, MavenChecksum, MavenCoordinates, Repository,
    RepositoryKind, RepositoryName, ResolutionOrder, SnapshotVersions, UnjudgedRelease,
    archive_extension, newest_holding, packaging_of,
};

/// The most of a pom read for its packaging.
const LARGEST_POM_READ: u64 = 1 << 20;

/// Downloads the Maven files the repositories hold, as far as a caller may read them and policy
/// lets their release pass.
pub struct MavenDownload<R, G, F, S, E, U, K, T> {
    pub repositories: R,
    pub access: G,
    pub files: F,
    pub store: Arc<S>,
    pub enforcement: E,
    /// What a remote repository pulls a file it does not hold yet through.
    pub pull_through: MavenPullThrough<U, K>,
    /// Where a download policy refuses is accounted for.
    pub trail: T,
}

/// What a download of a Maven file comes to.
pub enum MavenDownloaded {
    Served(Blob),
    Refused(Box<Refusal>),
    /// Policy has not decided its release yet; a retry may pass.
    Undecided(Undecided),
    /// Refused where the repository enforces policy: its release has no main archive for policy
    /// to judge it by.
    Unjudgeable(UnjudgedRelease),
    /// Alike for a repository nobody declared, one the caller may not read and a file it does
    /// not hold.
    NotKept,
}

impl<R, G, F, S, E, U, K, T> MavenDownload<R, G, F, S, E, U, K, T>
where
    R: Repositories,
    G: RepositoryAccess,
    F: MavenFiles,
    S: BlobStore + BlobUploads,
    E: Enforcement,
    U: MavenUpstream,
    K: RemoteMavenVersions,
    T: AuditTrail,
{
    /// The file `coordinates` names in `repository`, served as far as policy lets its release
    /// pass where the repository enforces it.
    pub async fn file(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<MavenDownloaded, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(MavenDownloaded::NotKept);
        };
        let Some((holder, coordinates, file)) = self.holder(caller, &kept, coordinates).await?
        else {
            return Ok(MavenDownloaded::NotKept);
        };
        if let Some(stopped) = self
            .judged(caller, &kept, holder.name(), &coordinates)
            .await?
        {
            return Ok(stopped);
        }
        if holder.name() != kept.name()
            && let Some(stopped) = self
                .judged(caller, &holder, holder.name(), &coordinates)
                .await?
        {
            return Ok(stopped);
        }
        let blob = self.store.get(&file.digest).await.map_err(unavailable)?;
        Ok(blob.map_or(MavenDownloaded::NotKept, MavenDownloaded::Served))
    }

    /// The file `coordinates` names in `repository`, as a HEAD tells it: policy is not asked.
    pub async fn head(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(None);
        };
        let holder = self.holder(caller, &kept, coordinates).await?;
        Ok(holder.map(|(_, _, file)| file))
    }

    /// The checksum by `algorithm` of the file `coordinates` names in `repository`, served
    /// unjudged: it carries none of the file's bytes.
    pub async fn checksum(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
    ) -> Result<Option<String>, PackageReadingUnavailable> {
        let file = self.head(caller, repository, coordinates).await?;
        Ok(file.map(|file| file.checksums.by(algorithm).to_owned()))
    }

    /// The versions of `group`'s `artifact` in `repository`, as its metadata lists them: policy is
    /// not asked, as no file's bytes are served.
    pub async fn artifact_versions(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> Result<Option<ArtifactVersions>, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(None);
        };
        if kept.kind() != RepositoryKind::Virtual {
            return self.versions_in(&kept, group, artifact).await;
        }
        let members = self.answering(caller, &kept, group, artifact).await?;
        let mut merged: Option<ArtifactVersions> = None;
        let mut failed = None;
        for member in members {
            match self.versions_in(&member, group, artifact).await {
                Ok(listed) => merged = merged_with(merged, listed),
                Err(
                    error @ (PackageReadingUnavailable::UpstreamFailed(_)
                    | PackageReadingUnavailable::UpstreamLimited { .. }),
                ) => {
                    tracing::warn!(repository = %kept.name(), member = %member.name(), %error, "a virtual repository lists its other members' versions as one fails it");
                    failed = Some(error);
                }
                Err(other) => return Err(other),
            }
        }
        match (merged, failed) {
            (None, Some(error)) => Err(error),
            (merged, _) => Ok(merged),
        }
    }

    /// The versions of `group`'s `artifact` `repository` lists, a remote's its upstream's too.
    async fn versions_in(
        &self,
        kept: &Repository,
        group: &str,
        artifact: &str,
    ) -> Result<Option<ArtifactVersions>, PackageReadingUnavailable> {
        let repository = kept.name();
        let held = self
            .files
            .versions(repository, group, artifact)
            .await
            .map_err(unavailable)?;
        let upstream = match self
            .pull_through
            .versions(&self.repositories, kept, group, artifact)
            .await
        {
            Ok(upstream) => upstream,
            Err(failed) if held.is_some() && !matches!(failed, MavenPullThroughFailed::Kept(_)) => {
                tracing::warn!(repository = %repository, %failed, "a remote lists the versions it holds alone as its upstream fails it");
                None
            }
            Err(failed) => return Err(pull_failed(failed)),
        };
        Ok(listed_with(upstream, held).map(ArtifactVersions::listed))
    }

    /// What the metadata of the snapshot `version` of `group`'s `artifact` states of its builds in
    /// `repository`: policy is not asked, as no file's bytes are served.
    pub async fn snapshot_versions(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> Result<Option<SnapshotVersions>, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(None);
        };
        let members = match kept.kind() {
            RepositoryKind::Virtual => self.answering(caller, &kept, group, artifact).await?,
            _ => vec![kept],
        };
        for member in members {
            let builds = self
                .builds_of(member.name(), group, artifact, version)
                .await?;
            if let Some(snapshot) = SnapshotVersions::of(&builds) {
                return Ok(Some(snapshot));
            }
        }
        Ok(None)
    }

    /// The file `coordinates` names: under a snapshot's base version, the newest build's that
    /// holds it, as the snapshot's metadata states it; none when no build holds it.
    async fn resolved(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<MavenCoordinates>, PackageReadingUnavailable> {
        if !coordinates.names_a_snapshot() {
            return Ok(Some(coordinates.clone()));
        }
        let MavenCoordinates {
            group,
            artifact,
            version,
            ..
        } = coordinates;
        let builds = self.builds_of(repository, group, artifact, version).await?;
        let classifier = coordinates.classifier.as_deref();
        let newest = newest_holding(&builds, classifier, &coordinates.extension);
        Ok(newest.map(|file| file.coordinates.clone()))
    }

    async fn builds_of(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> Result<Vec<HeldSnapshotFile>, PackageReadingUnavailable> {
        self.files
            .snapshot_files(repository, group, artifact, version)
            .await
            .map_err(unavailable)
    }

    /// The repository that holds the file `coordinates` names for `kept`, the coordinates it holds
    /// it under, and the file: `kept` itself unless it is virtual, else the first of its members
    /// answering for the artifact that holds it or pulls it through. A member that fails to answer
    /// ends the search.
    async fn holder(
        &self,
        caller: &Caller,
        kept: &Repository,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<(Repository, MavenCoordinates, KeptMavenFile)>, PackageReadingUnavailable>
    {
        let members = match kept.kind() {
            RepositoryKind::Virtual => {
                let (group, artifact) = (&coordinates.group, &coordinates.artifact);
                self.answering(caller, kept, group, artifact).await?
            }
            _ => vec![kept.clone()],
        };
        for member in members {
            let Some(resolved) = self.resolved(member.name(), coordinates).await? else {
                continue;
            };
            if let Some(file) = self.held(&member, &resolved).await? {
                return Ok(Some((member, resolved, file)));
            }
        }
        Ok(None)
    }

    /// The members of the virtual `group` that answer for `group_id`'s `artifact`: its Maven
    /// members the caller may read, local before remote, and only the local ones once any local
    /// member holds the artifact.
    async fn answering(
        &self,
        caller: &Caller,
        virtual_repository: &Repository,
        group_id: &str,
        artifact: &str,
    ) -> Result<Vec<Repository>, PackageReadingUnavailable> {
        let mut members = Vec::new();
        let mut readable_members = Vec::new();
        for name in virtual_repository.members() {
            let Some(member) = self.repositories.find(name).await.map_err(unavailable)? else {
                continue;
            };
            if member.ecosystem() != Ecosystem::Maven {
                continue;
            }
            match self.access.decide(caller, Action::Read, &member).await {
                Access::Granted => readable_members.push(member.name().clone()),
                Access::Refused => {}
                Access::Undecidable => return Err(unavailable(Undecidable)),
            }
            members.push(member);
        }
        let order = ResolutionOrder::new(members);
        let mut is_held_locally = false;
        for local in order
            .repositories()
            .iter()
            .filter(|member| member.kind() == RepositoryKind::Local)
        {
            let held = self.files.versions(local.name(), group_id, artifact).await;
            if held.map_err(unavailable)?.is_some() {
                is_held_locally = true;
                break;
            }
        }
        Ok(order
            .repositories()
            .iter()
            .filter(|member| readable_members.contains(member.name()))
            .filter(|member| !is_held_locally || member.kind() == RepositoryKind::Local)
            .cloned()
            .collect())
    }

    /// The file `coordinates` names as `repository` holds it; a remote's pulled through when it
    /// holds none yet.
    async fn held(
        &self,
        repository: &Repository,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, PackageReadingUnavailable> {
        let name = repository.name();
        let held = self.kept(name, coordinates).await?;
        if held.is_some() || repository.fetches_from().is_none() {
            return Ok(held);
        }
        let _turn = self.pull_through.turn(name, &coordinates.path()).await;
        let held = self.kept(name, coordinates).await?;
        if held.is_some() {
            return Ok(held);
        }
        let pulled = pull_through(
            &self.pull_through.upstream,
            self.store.as_ref(),
            &self.files,
            repository,
            coordinates,
            LARGEST_MAVEN_FILE,
        )
        .await;
        let is_reached = matches!(
            &pulled,
            Ok(_) | Err(MavenPullThroughFailed::Kept(_) | MavenPullThroughFailed::PastQuota)
        );
        record(&self.repositories, repository, is_reached).await;
        if pulled.map_err(pull_failed)? == PulledFile::NotUpstream {
            return Ok(None);
        }
        self.kept(name, coordinates).await
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, PackageReadingUnavailable> {
        self.files
            .kept(repository, coordinates)
            .await
            .map_err(unavailable)
    }

    /// The main archive a download of `coordinates` is judged by: the file itself when it is one,
    /// else its release's one classifier-less archive, or of several the one its pom packages; why
    /// it has none where its pom and module metadata are not all its release holds.
    async fn main_archive(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Result<KeptMavenFile, Option<UnjudgedRelease>>, PackageReadingUnavailable> {
        if coordinates.is_main_archive()
            && let Some(itself) = self.kept(repository, coordinates).await?
        {
            return Ok(Ok(itself));
        }
        let files = self
            .files
            .release_files(repository, coordinates)
            .await
            .map_err(unavailable)?;
        let archives: Vec<&MavenCoordinates> =
            files.iter().filter(|file| file.is_main_archive()).collect();
        let main = match archives.as_slice() {
            [] if files.iter().all(MavenCoordinates::holds_no_code) => {
                return Ok(Err(None));
            }
            [] => return Ok(Err(Some(UnjudgedRelease::NoMainArchive))),
            [one] => (*one).clone(),
            several => match self.packaged(repository, coordinates, several).await? {
                Some(packaged) => packaged.clone(),
                None => return Ok(Err(Some(UnjudgedRelease::SeveralMainArchives))),
            },
        };
        Ok(self
            .kept(repository, &main)
            .await?
            .ok_or(Some(UnjudgedRelease::NoMainArchive)))
    }

    /// Of `archives`, the one the release's pom packages; none without a pom that names one.
    async fn packaged<'a>(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        archives: &[&'a MavenCoordinates],
    ) -> Result<Option<&'a MavenCoordinates>, PackageReadingUnavailable> {
        let Some(pom) = self.kept(repository, &coordinates.pom()).await? else {
            return Ok(None);
        };
        let Some(blob) = self.store.get(&pom.digest).await.map_err(unavailable)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        blob.content
            .take(LARGEST_POM_READ)
            .read_to_end(&mut bytes)
            .await
            .map_err(unavailable)?;
        let extension = packaging_of(&bytes).as_deref().and_then(archive_extension);
        Ok(extension.and_then(|extension| {
            archives
                .iter()
                .copied()
                .find(|archive| archive.extension == extension)
        }))
    }

    /// What `repository`'s policy stops the download of `coordinates` with, its release read in
    /// `holder`; none where it enforces none.
    async fn judged(
        &self,
        caller: &Caller,
        repository: &Repository,
        holder: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<MavenDownloaded>, PackageReadingUnavailable> {
        if !repository.is_enforcement_enabled() {
            return Ok(None);
        }
        let name = repository.name();
        let main_archive = match self.main_archive(holder, coordinates).await? {
            Ok(main_archive) => main_archive,
            Err(unjudged) => return Ok(unjudged.map(MavenDownloaded::Unjudgeable)),
        };
        let decision = self
            .enforcement
            .on_pull(
                &name.to_string(),
                repository.authority().as_uuid(),
                &main_archive.digest,
                &main_archive.deployed_at,
            )
            .await;
        let digest = &main_archive.digest;
        Ok(match decision {
            PullDecision::Serve => None,
            PullDecision::ServeUnevaluated => {
                tracing::warn!(repository = %name, %digest, "download served unevaluated");
                None
            }
            PullDecision::Refuse(refusal) => {
                self.trail
                    .pull_refused(caller, repository, digest, &refusal.reference)
                    .await;
                Some(MavenDownloaded::Refused(Box::new(refusal)))
            }
            PullDecision::RefuseUnjudged | PullDecision::RefuseCompositionNotRecorded => {
                Some(MavenDownloaded::Undecided(Undecided::BeingEvaluated))
            }
            PullDecision::RefuseGivenUp(step) => {
                tracing::warn!(repository = %name, %digest, ?step, "download refused as evaluating the release was given up on");
                Some(MavenDownloaded::Undecided(Undecided::GivenUp(step)))
            }
            PullDecision::RefuseUnavailable => {
                Some(MavenDownloaded::Undecided(Undecided::PolicyUnavailable))
            }
        })
    }
}

fn pull_failed(failed: MavenPullThroughFailed) -> PackageReadingUnavailable {
    match failed {
        MavenPullThroughFailed::Kept(error) => PackageReadingUnavailable::Unavailable(error),
        MavenPullThroughFailed::PastQuota => PackageReadingUnavailable::PastQuota,
        MavenPullThroughFailed::Upstream(MavenUpstreamError::Limited { retry_after }) => {
            PackageReadingUnavailable::UpstreamLimited { retry_after }
        }
        upstream => PackageReadingUnavailable::UpstreamFailed(Box::new(upstream)),
    }
}

/// The versions and plugins an upstream lists, then the versions held it no longer lists; none
/// when neither lists any.
fn listed_with(
    upstream: Option<KeptUpstreamVersions>,
    held: Option<ArtifactVersions>,
) -> Option<ArtifactVersions> {
    let Some(upstream) = upstream.filter(lists_any) else {
        return held;
    };
    let last_updated = upstream.last_updated.unwrap_or(upstream.fetched_at);
    let mut versions = upstream.versions;
    let plugins = upstream.plugins;
    let Some(held) = held else {
        return Some(ArtifactVersions {
            versions,
            plugins,
            last_updated,
        });
    };
    for version in held.versions {
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Some(ArtifactVersions {
        versions,
        plugins,
        last_updated: last_updated.max(held.last_updated),
    })
}

/// `listed` merged into `merged`: each version once, in the order first listed, each plugin prefix
/// as first listed, the latest change.
fn merged_with(
    merged: Option<ArtifactVersions>,
    listed: Option<ArtifactVersions>,
) -> Option<ArtifactVersions> {
    let (Some(mut merged), Some(listed)) = (merged.clone(), listed.clone()) else {
        return merged.or(listed);
    };
    for version in listed.versions {
        if !merged.versions.contains(&version) {
            merged.versions.push(version);
        }
    }
    for plugin in listed.plugins {
        if !merged
            .plugins
            .iter()
            .any(|kept| kept.prefix == plugin.prefix)
        {
            merged.plugins.push(plugin);
        }
    }
    merged.last_updated = merged.last_updated.max(listed.last_updated);
    Some(merged)
}

#[derive(Debug, thiserror::Error)]
#[error("whether the caller may read a member cannot be told")]
struct Undecidable;

fn lists_any(upstream: &KeptUpstreamVersions) -> bool {
    !upstream.versions.is_empty() || !upstream.plugins.is_empty()
}
