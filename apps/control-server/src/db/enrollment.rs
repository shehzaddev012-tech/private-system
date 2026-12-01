//! One-time device enrolment tokens.

use harbor_crypto::random;
use sqlx::{FromRow, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Clone, Debug, FromRow)]
pub struct EnrollmentRow {
    pub id: Uuid,
    pub name_hint: Option<String>,
    pub group_id: Option<Uuid>,
    pub created_by: Uuid,
}

/// Create a token. Returns `(id, plaintext token, expiry)`; the plaintext is shown once.
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    created_by: Uuid,
    name_hint: Option<&str>,
    group_id: Option<Uuid>,
    ttl: Duration,
) -> sqlx::Result<(Uuid, String, OffsetDateTime)> {
    let id = Uuid::now_v7();
    let token = random::token(32);
    let expires = OffsetDateTime::now_utc() + ttl;
    sqlx::query("INSERT INTO enrollment_tokens (id, token_hash, name_hint, group_id, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id)
        .bind(random::sha256(token.as_bytes()).to_vec())
        .bind(name_hint.map(str::trim))
        .bind(group_id)
        .bind(created_by)
        .bind(expires)
        .execute(exec)
        .await?;
    Ok((id, token, expires))
}

/// Atomically consume an unused, unexpired token.
pub async fn consume<'e>(
    exec: impl PgExecutor<'e>,
    token: &str,
) -> sqlx::Result<Option<EnrollmentRow>> {
    sqlx::query_as(
        "UPDATE enrollment_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING id, name_hint, group_id, created_by",
    )
    .bind(random::sha256(token.as_bytes()).to_vec())
    .fetch_optional(exec)
    .await
}

pub async fn link_device<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE enrollment_tokens SET used_by_device = $2 WHERE id = $1")
        .bind(id)
        .bind(device_id)
        .execute(exec)
        .await?;
    Ok(())
}
