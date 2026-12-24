//! The steps of a `vauban maintain` run: one that fails keeps none of the others from running, and
//! the run fails naming each that did, and why.

use std::error::Error;
use std::future::Future;
use std::num::NonZeroU64;
use std::time::Duration;

use vauban_provenance::infrastructure::SigstoreSignatures;

use crate::contexts::identity::{AuditSettings, LifetimeSettings, TotpSettings};
use crate::contexts::intel::AdvisorySettings;
use crate::contexts::storage::DurableSettings;
use crate::contexts::{identity, intel, policy, provenance, registry, storage};

/// What a run needs to do its housekeeping.
pub struct Upkeep {
    pub durable: DurableSettings,
    pub audit: AuditSettings,
    pub lifetime: LifetimeSettings,
    pub totp: TotpSettings,
    pub signatures: SigstoreSignatures,
    pub advisories: AdvisorySettings,
    pub gc_grace: Duration,
    pub database_storage: Option<NonZeroU64>,
}

impl Upkeep {
    /// Retention goes before the collection of blobs, which frees what it let go of; the scoring of
    /// advisories before the findings rebuild it asks for; the feeds' sync before the verdicts that
    /// ended, judged again on what it brought.
    pub async fn run(self) -> Result<(), Box<dyn Error>> {
        let Self {
            durable,
            audit,
            lifetime,
            totp,
            signatures,
            advisories,
            gc_grace,
            database_storage,
        } = self;
        let mut steps = Steps::default();
        let step = identity::upkeep::keep_audit_partitions(&audit);
        steps.run("the audit partitions", step).await;
        let step = registry::upkeep::forget_refusals_met_past_retention(&durable, &audit);
        steps.run("the refusals met past retention", step).await;
        let step = identity::upkeep::tidy_sign_in(&durable, &lifetime);
        steps.run("the sign-in clean-up", step).await;
        let step = identity::upkeep::reseal_totp(&durable, &totp);
        steps.run("the resealing of TOTP secrets", step).await;
        let step = registry::upkeep::apply_repository_retention(&durable, &audit, gc_grace);
        steps.run("retention", step).await;
        let step = policy::upkeep::lapse_expired_waivers(&durable, &audit);
        steps.run("the lapse of waivers", step).await;
        let step = policy::upkeep::forget_old_unevaluated_pulls(&durable);
        steps.run("the clean-up of unevaluated pulls", step).await;
        let step = policy::upkeep::forget_old_unavailable_pulls(&durable);
        steps.run("the clean-up of unavailable pulls", step).await;
        let step = storage::forget_old_read_cache_signals(&durable);
        steps.run("the clean-up of read cache signals", step).await;
        let step = policy::upkeep::forget_old_policy_previews(&durable);
        steps.run("the clean-up of policy previews", step).await;
        let step = registry::upkeep::forget_maven_artifacts_upstreams_lack(&durable);
        steps.run("the Maven artifacts upstreams lack", step).await;
        let step = registry::upkeep::forget_old_removed_fetches(&durable);
        steps.run("the clean-up of removed images", step).await;
        let step = policy::upkeep::remove_verdicts_superseded(&durable);
        steps.run("the removal of superseded verdicts", step).await;
        let step = intel::score_advisories_when_asked(&audit);
        steps
            .run("the scoring of advisories kept before", step)
            .await;
        let step = intel::rebuild_findings_when_asked(&durable, &audit, database_storage);
        steps.run("the findings rebuild", step).await;
        let step = registry::upkeep::compose_uncomposed_package_versions(&durable);
        steps.run("the composition of npm versions", step).await;
        let step = registry::upkeep::compose_uncomposed_images(&durable);
        steps.run("the composition of images", step).await;
        let step = registry::upkeep::compose_uncomposed_maven_files(&durable);
        steps.run("the composition of Maven files", step).await;
        let step = registry::upkeep::publish_what_versions_are_held_as_once(&durable);
        steps.run("what npm versions are held as", step).await;
        let step = provenance::check_unknown_signatures_again(&durable, &signatures);
        steps.run("the check of unknown signatures", step).await;
        let step = provenance::rewrite_trusted_keys_kept_before(&durable);
        steps.run("the rewrite of trusted keys", step).await;
        let step = provenance::tell_apart_key_bundles_kept_before(&durable, &signatures);
        steps.run("the bundles made with a key", step).await;
        let step = provenance::check_key_signatures_left(&durable, &signatures);
        steps.run("the check of key signatures", step).await;
        let step = registry::upkeep::collect_unreferenced_blobs(&durable, gc_grace);
        steps.run("the collection of blobs", step).await;
        let step = intel::sync_advisory_feeds(&durable, &advisories);
        steps.run("the feeds' sync", step).await;
        let step = provenance::read_what_was_attached_before(&durable, signatures);
        steps.run("the signatures held before", step).await;
        let step = policy::upkeep::judge_expired_verdicts_again(&durable);
        steps.run("the verdicts that ended", step).await;
        steps.ended()
    }
}

#[derive(Default)]
struct Steps {
    failed: Vec<String>,
}

impl Steps {
    async fn run(
        &mut self,
        name: &'static str,
        step: impl Future<Output = Result<(), Box<dyn Error>>>,
    ) {
        if let Err(error) = step.await {
            eprintln!("vauban maintain: {name} failed: {error}");
            self.failed.push(format!("{name} ({error})"));
        }
    }

    /// How the run ended, once every step had its turn.
    fn ended(self) -> Result<(), Box<dyn Error>> {
        if self.failed.is_empty() {
            return Ok(());
        }
        Err(format!("these steps failed: {}", self.failed.join(", ")).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn failing() -> Result<(), Box<dyn Error>> {
        Err("out of room".into())
    }

    #[tokio::test]
    async fn a_step_that_fails_keeps_none_after_it_from_running() {
        let mut has_run = false;
        let mut steps = Steps::default();

        steps.run("the findings rebuild", failing()).await;
        steps
            .run("the feeds' sync", async {
                has_run = true;
                Ok(())
            })
            .await;

        assert!(has_run);
    }

    #[tokio::test]
    async fn the_run_fails_naming_every_step_that_did_and_why() {
        let mut steps = Steps::default();
        steps.run("the findings rebuild", failing()).await;
        steps.run("the feeds' sync", async { Ok(()) }).await;
        steps.run("the collection of blobs", failing()).await;

        let ended = steps.ended().map_err(|error| error.to_string());

        let named = "these steps failed: the findings rebuild (out of room), the collection of blobs (out of room)";
        assert_eq!(ended, Err(named.to_owned()));
    }

    #[tokio::test]
    async fn a_run_whose_steps_all_succeed_does_too() {
        let mut steps = Steps::default();
        steps.run("the feeds' sync", async { Ok(()) }).await;

        assert!(steps.ended().is_ok());
    }
}
