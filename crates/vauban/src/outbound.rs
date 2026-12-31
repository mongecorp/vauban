//! Every setting says whether it names a destination Vauban connects to (#109), and where each
//! one leads.

use url::Url;
use vauban_registry::application::port::Repositories;
use vauban_registry::domain::Repository;
use vauban_storage::application::port::{OutboundSetting, OutboundSettings, OutboundUnavailable};

/// Settings naming a destination Vauban connects to.
pub const OUTBOUND: &[&str] = &[
    "DATABASE_URL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "VAUBAN_ADVISORY_SOURCE",
    "VAUBAN_AUDIT_DATABASE_URL",
    "VAUBAN_BREACHED_PASSWORDS_URL",
    "VAUBAN_MIGRATION_DATABASE_URL",
    "VAUBAN_OIDC_ISSUER",
    "VAUBAN_REPOSITORIES",
    "VAUBAN_S3_ENDPOINT",
];

/// Every outbound setting, and where it leads: the URL `read` gives, or, for the repositories,
/// each kept remote's `upstreams`, whatever this process was handed.
pub fn destinations(
    read: impl Fn(&str) -> Option<String>,
    upstreams: &[String],
) -> Vec<OutboundSetting> {
    OUTBOUND
        .iter()
        .map(|&setting| OutboundSetting {
            setting,
            destinations: if setting == "VAUBAN_REPOSITORIES" {
                upstreams
                    .iter()
                    .filter_map(|upstream| host_and_port(upstream))
                    .collect()
            } else {
                read(setting).map_or_else(Vec::new, |value| {
                    host_and_port(&value).into_iter().collect()
                })
            },
        })
        .collect()
}

/// Where this process connects: its environment, and the remote repositories kept.
pub struct InstallDestinations<R> {
    repositories: R,
}

impl<R> InstallDestinations<R> {
    pub fn new(repositories: R) -> Self {
        Self { repositories }
    }
}

impl<R: Repositories> OutboundSettings for InstallDestinations<R> {
    async fn settings(&self) -> Result<Vec<OutboundSetting>, OutboundUnavailable> {
        let kept = self
            .repositories
            .listed()
            .await
            .map_err(|error| OutboundUnavailable(Box::new(error)))?;
        Ok(destinations(
            |setting| std::env::var(setting).ok(),
            &registries_asked(&kept),
        ))
    }
}

/// The registry each remote among `kept` fetches from.
fn registries_asked(kept: &[Repository]) -> Vec<String> {
    kept.iter()
        .filter_map(Repository::fetches_from)
        .map(|upstream| upstream.registry().to_owned())
        .collect()
}

/// A URL's `host:port`, or its host alone when it names no port; never its credentials, path or
/// query.
fn host_and_port(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// Settings naming no destination.
#[cfg(test)]
const LOCAL: &[&str] = &[
    "VAUBAN_ACCESS_FILE",
    "VAUBAN_ADVISORY_FEEDS",
    "VAUBAN_ADVISORY_MIRROR",
    "VAUBAN_ADVISORY_STALE_AFTER_HOURS",
    "VAUBAN_ADVISORY_UNLISTED_PERCENT",
    "VAUBAN_AUDIT_RETENTION_MONTHS",
    "VAUBAN_BOOTSTRAP_PASSWORD",
    "VAUBAN_BOOTSTRAP_PRINCIPAL",
    "VAUBAN_CACHE_DIRECTORY",
    "VAUBAN_CACHE_DISK_SIZE",
    "VAUBAN_CACHE_MEMORY_SIZE",
    "VAUBAN_DATABASE_STORAGE_BYTES",
    "VAUBAN_EXTRACTION_DURATION_SECONDS",
    "VAUBAN_EXTRACTION_ENTRIES",
    "VAUBAN_EXTRACTION_EXECUTABLE_BYTES",
    "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_IMAGE",
    "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER",
    "VAUBAN_EXTRACTION_PACKAGE_DATABASE_BYTES",
    "VAUBAN_EXTRACTION_PATH_DEPTH",
    "VAUBAN_GC_GRACE_SECONDS",
    "VAUBAN_LISTEN",
    "VAUBAN_MIGRATION_PATIENCE_SECONDS",
    "VAUBAN_NPM_PACKUMENT_REFRESH_SECONDS",
    "VAUBAN_NPM_UPSTREAM_CREDENTIALS",
    "VAUBAN_OCI_ENABLED",
    "VAUBAN_OCI_TAG_REFRESH_SECONDS",
    "VAUBAN_OIDC_CLIENT_ID",
    "VAUBAN_OIDC_CLIENT_SECRET",
    "VAUBAN_OIDC_NAME_CLAIM",
    "VAUBAN_OIDC_REQUIRED_ACR",
    "VAUBAN_PUBLIC_URL",
    "VAUBAN_PULLS_WAITING_AT_ONCE",
    "VAUBAN_PULL_EVALUATION_TIMEOUT_SECONDS",
    "VAUBAN_PULL_JUDGING_TIMEOUT_MS",
    "VAUBAN_PULL_SECRETS",
    "VAUBAN_S3_ACCESS_KEY_ID",
    "VAUBAN_S3_BUCKET",
    "VAUBAN_S3_REGION",
    "VAUBAN_S3_SECRET_ACCESS_KEY",
    "VAUBAN_SECOND_FACTORS_REQUIRED",
    "VAUBAN_SESSION_ABSOLUTE_SECONDS",
    "VAUBAN_SESSION_IDLE_SECONDS",
    "VAUBAN_STALLED_CONNECTION_SECONDS",
    "VAUBAN_TOKEN_SIGNING_KEYS",
    "VAUBAN_TOTP_KEYS",
    "VAUBAN_TRUSTED_PROXIES",
    "VAUBAN_TRUSTED_ROOT",
    "VAUBAN_UPSTREAM_CREDENTIALS",
    "VAUBAN_UPSTREAM_DOWNLOADS",
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory;
    use vauban_ecosystem::contract::Ecosystem;

    use super::*;
    use crate::Cmd;

    /// Every setting a process reads: its command line's, and the collector `vauban-telemetry` reads.
    fn read_settings() -> BTreeSet<String> {
        let mut read = settings(&Cmd::command());
        read.insert(vauban_telemetry::OTLP_ENDPOINT.to_owned());
        read
    }

    fn settings(command: &clap::Command) -> BTreeSet<String> {
        command
            .get_arguments()
            .filter_map(clap::Arg::get_env)
            .map(|name| name.to_string_lossy().into_owned())
            .chain(command.get_subcommands().flat_map(settings))
            .collect()
    }

    #[test]
    fn every_setting_says_whether_it_names_an_outbound_destination() {
        let classified: BTreeSet<String> = OUTBOUND
            .iter()
            .chain(LOCAL)
            .map(|name| name.to_string())
            .collect();

        assert_eq!(read_settings(), classified);
    }

    #[test]
    fn a_retired_remote_names_no_destination() {
        let remote = |name: &str, upstream: &str| {
            Repository::remote(
                name.parse().expect("a repository name"),
                Ecosystem::Oci,
                upstream.parse().expect("an upstream"),
            )
        };
        let kept = [
            remote("dockerhub", "registry-1.docker.io"),
            remote("quay", "quay.io").with_retirement(true),
        ];

        assert_eq!(registries_asked(&kept), ["https://registry-1.docker.io"]);
    }

    /// What the environment holds, as `pairs` say.
    fn holding(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let held: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| {
            held.iter()
                .find(|(held, _)| held == name)
                .map(|(_, value)| value.clone())
        }
    }

    fn leading_from(setting: &str, pairs: &[(&str, &str)]) -> Vec<String> {
        leading_from_kept(setting, pairs, &[])
    }

    /// Where a setting leads, with the remote repositories' upstreams as the database keeps them.
    fn leading_from_kept(setting: &str, pairs: &[(&str, &str)], upstreams: &[&str]) -> Vec<String> {
        let upstreams: Vec<String> = upstreams
            .iter()
            .map(|upstream| upstream.to_string())
            .collect();
        destinations(holding(pairs), &upstreams)
            .into_iter()
            .find(|outbound| outbound.setting == setting)
            .expect("every outbound setting is listed")
            .destinations
    }

    #[test]
    fn every_outbound_setting_is_listed_whether_set_or_not() {
        let listed: Vec<&str> = destinations(holding(&[]), &[])
            .iter()
            .map(|outbound| outbound.setting)
            .collect();

        assert_eq!(listed, OUTBOUND);
    }

    #[test]
    fn an_unset_setting_leads_nowhere() {
        assert!(leading_from("VAUBAN_S3_ENDPOINT", &[]).is_empty());
    }

    #[test]
    fn a_destination_never_shows_the_credentials_its_url_carries() {
        let database = "postgres://vauban_app:app_pw@db.internal:5432/vauban";

        assert_eq!(
            leading_from("DATABASE_URL", &[("DATABASE_URL", database)]),
            ["db.internal:5432"]
        );
    }

    #[test]
    fn a_destination_never_shows_a_path_or_a_query() {
        let issuer = "https://id.example/realms/vauban?prompt=login";

        assert_eq!(
            leading_from("VAUBAN_OIDC_ISSUER", &[("VAUBAN_OIDC_ISSUER", issuer)]),
            ["id.example"]
        );
    }

    #[test]
    fn a_url_without_a_port_leads_to_its_host_alone() {
        assert_eq!(
            leading_from(
                "VAUBAN_S3_ENDPOINT",
                &[("VAUBAN_S3_ENDPOINT", "https://s3.example")]
            ),
            ["s3.example"]
        );
    }

    #[test]
    fn an_ipv6_host_keeps_its_brackets() {
        assert_eq!(
            leading_from(
                "DATABASE_URL",
                &[("DATABASE_URL", "postgres://u:p@[::1]:5432/db")]
            ),
            ["[::1]:5432"]
        );
    }

    #[test]
    fn the_repositories_lead_to_each_kept_remote_s_upstream() {
        let kept = ["https://registry-1.docker.io", "https://quay.example:5000"];

        assert_eq!(
            leading_from_kept("VAUBAN_REPOSITORIES", &[], &kept),
            ["registry-1.docker.io", "quay.example:5000"]
        );
    }

    #[test]
    fn the_repositories_lead_where_the_kept_remotes_do_whatever_this_process_was_handed() {
        let handed = [("VAUBAN_REPOSITORIES", "old=https://old.example")];

        assert_eq!(
            leading_from_kept("VAUBAN_REPOSITORIES", &handed, &["https://new.example"]),
            ["new.example"]
        );
    }
}
