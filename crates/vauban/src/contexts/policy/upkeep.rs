//! What `maintain` does for policy.

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_policy::application::port::{PolicyPreviews, ReevaluateReleased, UnevaluatedPullLog};
use vauban_policy::application::{expiring_waivers, lapse_waivers};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicyPreviews, PostgresUnevaluatedPulls, PostgresUnjudgedArtefacts, PostgresWaivers,
};

use crate::contexts::identity::AuditSettings;
use crate::contexts::policy::released_reevaluation;
use crate::contexts::storage::{DurableSettings, InstalledManifests};

/// How long the hourly counts of unevaluated pulls are kept: longer than the overview reads.
const UNEVALUATED_PULLS_KEPT: time::Duration = time::Duration::days(7);

/// Forgets the hourly counts of unevaluated pulls older than [`UNEVALUATED_PULLS_KEPT`].
pub async fn forget_old_unevaluated_pulls(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresUnevaluatedPulls::new(durable.pool().await?)
        .forget_before(OffsetDateTime::now_utc() - UNEVALUATED_PULLS_KEPT)
        .await?;
    Ok(())
}

/// How long a draft policy's preview is kept: longer than anyone reads one.
const POLICY_PREVIEWS_KEPT: time::Duration = time::Duration::days(1);

/// Forgets the previews of draft policies started more than [`POLICY_PREVIEWS_KEPT`] ago.
pub async fn forget_old_policy_previews(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresPolicyPreviews::new(durable.pool().await?)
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
    let pool = durable.pool().await?;
    let audit_pool = PgPoolOptions::new()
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
