//! What `maintain` does for identity.

use sqlx::postgres::PgPoolOptions;
use vauban_identity::application::{
    close_ended_passkey_ceremonies, close_ended_pending_sessions, close_ended_provider_sign_ins,
    close_ended_sessions, forget_expired_invitations, forget_expired_reset_links,
    forget_expired_sign_up_requests, forget_quiet_attempts, reseal_totp_factors,
};
use vauban_identity::infrastructure::audit::AuditPartitions;
use vauban_identity::infrastructure::postgres::{
    PostgresInvitations, PostgresPasskeyCeremonies, PostgresPasswordResets,
    PostgresPendingSessions, PostgresProviderSignIns, PostgresSessions, PostgresSignInThrottle,
    PostgresSignUps, PostgresTotpFactors,
};

use crate::contexts::identity::{AuditSettings, LifetimeSettings, TotpSettings};
use crate::contexts::storage::DurableSettings;

/// Purges the sessions past their lifetime, the sign-ins left pending past theirs, and the
/// sign-in attempts no policy counts any more.
pub async fn tidy_sign_in(
    durable: &DurableSettings,
    lifetime: &LifetimeSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let closed =
        close_ended_sessions(&PostgresSessions::new(pool.clone()), lifetime.lifetime()).await?;
    let unfinished =
        close_ended_pending_sessions(&PostgresPendingSessions::new(pool.clone())).await?;
    let unanswered =
        close_ended_passkey_ceremonies(&PostgresPasskeyCeremonies::new(pool.clone())).await?;
    let unreturned =
        close_ended_provider_sign_ins(&PostgresProviderSignIns::new(pool.clone())).await?;
    let forgotten = forget_quiet_attempts(&PostgresSignInThrottle::new(pool.clone())).await?;
    let expired = forget_expired_invitations(&PostgresInvitations::new(pool.clone())).await?;
    let unused = forget_expired_reset_links(&PostgresPasswordResets::new(pool.clone())).await?;
    let unreviewed = forget_expired_sign_up_requests(&PostgresSignUps::new(pool)).await?;
    println!(
        "vauban maintain: closed {closed} ended sessions, {unfinished} unfinished sign-ins and \
         {unanswered} unanswered passkey ceremonies and {unreturned} provider sign-ins never \
         returned from, forgot {forgotten} quiet sign-in keys, {expired} expired invitations, \
         {unused} expired reset links and {unreviewed} unreviewed sign-up requests"
    );
    Ok(())
}

/// Reseals every TOTP secret under the newest key, so an older key can leave the ring.
pub async fn reseal_totp(
    durable: &DurableSettings,
    totp: &TotpSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let keyring = totp.keyring()?;
    let factors = PostgresTotpFactors::new(durable.task_pool().await?);
    let resealing = reseal_totp_factors(&factors, &keyring).await?;
    println!(
        "vauban maintain: resealed {} TOTP secrets under the newest key",
        resealing.resealed
    );
    if resealing.unopened > 0 {
        eprintln!(
            "vauban maintain: {} TOTP secrets are sealed under a key no longer on the ring",
            resealing.unopened
        );
    }
    Ok(())
}

/// Months of partitions prepared ahead, so a write never finds its month missing.
const AUDIT_MONTHS_AHEAD: i32 = 2;

pub async fn keep_audit_partitions(
    settings: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&settings.migration_database_url)
        .await?;
    let partitions = AuditPartitions::new(pool);
    partitions.prepare(AUDIT_MONTHS_AHEAD).await?;
    if let Some(months) = settings.audit_retention_months {
        let dropped = partitions.drop_older_than(i32::from(months)).await?;
        println!("vauban maintain: dropped {dropped} audit partitions past retention");
    }
    Ok(())
}
