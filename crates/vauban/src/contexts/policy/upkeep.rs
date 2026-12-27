//! What `maintain` does for policy.

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::{HourlyPullLog, PolicyPreviews, ReevaluateReleased};
use vauban_policy::application::{
    expiring_waivers, judge_expired_again, lapse_waivers, remove_superseded_verdicts,
};
use vauban_policy::infrastructure::postgres::{
    PostgresExpiredVerdicts, PostgresPolicies, PostgresPolicyPreviews, PostgresSupersededVerdicts,
    PostgresUnavailablePulls, PostgresUnevaluatedPulls, PostgresUnjudgedArtefacts, PostgresWaivers,
};

use crate::connections;
use crate::contexts::identity::AuditSettings;
use crate::contexts::policy::deliveries::POLICY;
use crate::contexts::policy::released_reevaluation;
use crate::contexts::storage::{DurableSettings, InstalledManifests};

/// How long the hourly counts of pulls are kept: longer than the overview reads.
const HOURLY_PULLS_KEPT: time::Duration = time::Duration::days(7);

/// Forgets the hourly counts of unevaluated pulls older than [`HOURLY_PULLS_KEPT`].
pub async fn forget_old_unevaluated_pulls(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresUnevaluatedPulls::new(durable.task_pool().await?)
        .forget_before(OffsetDateTime::now_utc() - HOURLY_PULLS_KEPT)
        .await?;
    Ok(())
}

/// Forgets the hourly counts of pulls refused as unavailable older than [`HOURLY_PULLS_KEPT`].
pub async fn forget_old_unavailable_pulls(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresUnavailablePulls::new(durable.task_pool().await?)
        .forget_before(OffsetDateTime::now_utc() - HOURLY_PULLS_KEPT)
        .await?;
    Ok(())
}

/// How long a draft policy's preview is kept: longer than anyone reads one.
const POLICY_PREVIEWS_KEPT: time::Duration = time::Duration::days(1);

/// Forgets the previews of draft policies started more than [`POLICY_PREVIEWS_KEPT`] ago.
pub async fn forget_old_policy_previews(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresPolicyPreviews::new(durable.task_pool().await?)
        .forget_started_before(OffsetDateTime::now_utc() - POLICY_PREVIEWS_KEPT)
        .await?;
    Ok(())
}

/// Takes out the waivers past their expiry, each audited as expired, and names those about to
/// expire.
pub async fn lapse_expired_waivers(
    durable: &DurableSettings,
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let audit_pool = PgPoolOptions::new()
        .max_connections(connections::TASK_AUDIT)
        .connect(&audit.audit_database_url)
        .await?;
    let (waivers, now) = (
        PostgresWaivers::new(pool.clone()),
        OffsetDateTime::now_utc(),
    );
    let lapsed = lapse_waivers(
        &LocalAuthorisation::new(PostgresGrants::new(pool)),
        &PostgresAudit::new(audit_pool),
        &waivers,
        now,
    )
    .await?;
    println!("vauban maintain: lapsed {} expired waivers", lapsed.len());
    for waiver in expiring_waivers(&waivers, now).await? {
        println!(
            "vauban maintain: waiver {} on {} expires at {}",
            waiver.id, waiver.advisory, waiver.expires_at
        );
    }
    Ok(())
}

/// Judges at once the released artefacts among `touched`, keeping those that became
/// non-compliant.
pub async fn reevaluate_released_artefacts(
    pool: PgPool,
    manifests: InstalledManifests,
    touched: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let reevaluated = released_reevaluation(
        pool.clone(),
        manifests,
        PostgresUnjudgedArtefacts::new(pool),
    )
    .reevaluate_released_among(touched, OffsetDateTime::now_utc())
    .await?;
    println!(
        "vauban maintain: {} released artefacts judged, {} could not be judged",
        reevaluated.judged, reevaluated.unjudged
    );
    Ok(())
}

/// Removes the verdicts that can no longer be current.
pub async fn remove_verdicts_superseded(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let verdicts = PostgresSupersededVerdicts::new(durable.task_pool().await?);
    let removed = remove_superseded_verdicts(&verdicts, OffsetDateTime::now_utc()).await?;
    println!("vauban maintain: removed {removed} superseded verdicts");
    Ok(())
}

/// Leaves to `work` the held artefacts whose verdicts have ended, once the feeds are up to date.
pub async fn judge_expired_verdicts_again(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let expired = judge_expired_again(
        &PostgresExpiredVerdicts::new(pool.clone(), POLICY),
        &PostgresPolicies::new(pool.clone()),
        &PostgresAdvisorySets::new(pool.clone()),
        &PostgresUnjudgedArtefacts::new(pool),
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!("vauban maintain: {expired} artefacts whose verdicts ended are judged again");
    Ok(())
}
