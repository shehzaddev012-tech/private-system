//! One-time account invites.

use harbor_crypto::random;
use sqlx::{FromRow, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Consumed invite.
#[derive(Clone, Debug, FromRow)]
pub struct InviteRow {
    pub id: Uuid,
    pub user_id: Uuid,
}

/// Create an invite; returns the plaintext token (shown once) and its expiry.
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    created_by: Uuid,
    ttl: Duration,
) -> sqlx::Result<(String, OffsetDateTime)> {
    let token = random::token(32);
    let expires = OffsetDateTime::now_utc() + ttl;
    sqlx::query("INSERT INTO user_invites (id, user_id, token_hash, created_by, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(random::sha256(token.as_bytes()).to_vec())
        .bind(created_by)
        .bind(expires)
        .execute(exec)
        .await?;
    Ok((token, expires))
}

/// Look up an unused, unexpired invite without consuming it.
pub async fn peek<'e>(exec: impl PgExecutor<'e>, token: &str) -> sqlx::Result<Option<InviteRow>> {
    sqlx::query_as(
        "SELECT id, user_id FROM user_invites WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(random::sha256(token.as_bytes()).to_vec())
    .fetch_optional(exec)
    .await
}

/// Atomically mark an unused, unexpired invite as used.
pub async fn consume<'e>(
    exec: impl PgExecutor<'e>,
    token: &str,
) -> sqlx::Result<Option<InviteRow>> {
    sqlx::query_as(
        "UPDATE user_invites SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING id, user_id",
    )
    .bind(random::sha256(token.as_bytes()).to_vec())
    .fetch_optional(exec)
    .await
}

/// Void every outstanding invite for a user (re-issue, disable).
pub async fn void_for_user<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE user_invites SET used_at = now() WHERE user_id = $1 AND used_at IS NULL")
        .bind(user_id)
        .execute(exec)
        .await?;
    Ok(())
}
