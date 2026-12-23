use std::time::Duration;

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{
    HeldFactorKinds, HeldSession, IdentityStoreError, ReEnrolment, SecondStepProof, Sessions,
    SignedInPrincipal,
};
use crate::domain::{SessionHash, SessionLifetime};

#[derive(Clone)]
pub struct PostgresSessions {
    pool: PgPool,
}

impl PostgresSessions {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn microseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn since(microseconds: i64) -> Duration {
    Duration::from_micros(microseconds.max(0).unsigned_abs())
}

impl Sessions for PostgresSessions {
    async fn open(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
    ) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO session (identifier_hash, principal_id, second_step_at)
             SELECT $1, id, now() FROM principal WHERE id = $2 AND state = 'active' FOR SHARE",
            &session.0[..],
            principal.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn open_after_second_step(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        proof: SecondStepProof,
    ) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO session (identifier_hash, principal_id, second_step_at, began_with_recovery_code)
             SELECT $1, id, now(), $3 FROM principal
             WHERE id = $2 AND state = 'active' FOR SHARE",
            &session.0[..],
            principal.as_uuid(),
            proof == SecondStepProof::RecoveryCode
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn find(&self, session: &SessionHash) -> Result<Option<HeldSession>, IdentityStoreError> {
        let held = sqlx::query!(
            r#"SELECT principal.id, principal.name,
                      (EXTRACT(EPOCH FROM now() - session.created_at) * 1000000)::bigint AS "age_micros!",
                      (EXTRACT(EPOCH FROM now() - session.last_seen_at) * 1000000)::bigint AS "idle_micros!",
                      (EXTRACT(EPOCH FROM now() - session.second_step_at) * 1000000)::bigint AS proven_micros,
                      EXISTS (SELECT 1 FROM totp_factor
                              WHERE totp_factor.principal_id = principal.id
                                AND totp_factor.enrolled_at IS NOT NULL) AS "holds_totp!",
                      EXISTS (SELECT 1 FROM passkey
                              WHERE passkey.principal_id = principal.id) AS "holds_passkey!",
                      EXISTS (SELECT 1 FROM provider_identity
                              WHERE provider_identity.principal_id = principal.id) AS "is_provider_principal!",
                      CASE WHEN session.began_with_recovery_code
                                AND NOT EXISTS (SELECT 1 FROM totp_factor
                                                WHERE totp_factor.principal_id = principal.id
                                                  AND totp_factor.enrolled_at > session.created_at)
                                AND NOT EXISTS (SELECT 1 FROM passkey
                                                WHERE passkey.principal_id = principal.id
                                                  AND passkey.enrolled_at > session.created_at)
                           THEN (SELECT count(*) FROM recovery_code
                                 WHERE recovery_code.principal_id = principal.id)
                      END AS re_enrolment_codes_left
               FROM session JOIN principal ON principal.id = session.principal_id
               WHERE session.identifier_hash = $1 AND principal.state = 'active'"#,
            &session.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        let Some(row) = held else {
            return Ok(None);
        };
        let name = row.name.parse().map_err(|_| {
            IdentityStoreError(format!("a stored principal name is invalid: {}", row.id))
        })?;
        Ok(Some(HeldSession {
            principal: SignedInPrincipal {
                id: PrincipalId::from_uuid(row.id),
                name,
            },
            age: since(row.age_micros),
            idle: since(row.idle_micros),
            proven_age: row.proven_micros.map(since),
            held_factors: HeldFactorKinds {
                totp: row.holds_totp,
                passkey: row.holds_passkey,
            },
            is_provider_principal: row.is_provider_principal,
            re_enrolment: row.re_enrolment_codes_left.map(|left| ReEnrolment {
                recovery_codes_left: left.unsigned_abs(),
            }),
        }))
    }

    async fn mark_proven(&self, session: &SessionHash) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "UPDATE session SET second_step_at = now() WHERE identifier_hash = $1",
            &session.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn extend(&self, session: &SessionHash) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "UPDATE session SET last_seen_at = now() WHERE identifier_hash = $1",
            &session.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn close(&self, session: &SessionHash) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "DELETE FROM session WHERE identifier_hash = $1",
            &session.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn close_ended(&self, lifetime: SessionLifetime) -> Result<u64, IdentityStoreError> {
        let closed = sqlx::query!(
            "DELETE FROM session
             WHERE created_at < now() - make_interval(secs => $1::bigint / 1000000.0)
                OR last_seen_at < now() - make_interval(secs => $2::bigint / 1000000.0)",
            microseconds(lifetime.absolute),
            microseconds(lifetime.idle)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(closed.rows_affected())
    }
}
