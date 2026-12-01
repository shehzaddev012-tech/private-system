//! Rotating refresh tokens bound to a client device. Reuse of a rotated token
//! is treated as theft and revokes the whole family.

use std::net::IpAddr;

use harbor_crypto::random;
use ipnetwork::IpNetwork;
use sqlx::{FromRow, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Clone, Debug, FromRow)]
pub struct RefreshRow {
    pub id: Uuid,
    pub family_id: Uuid,
    pub user_id: Uuid,
    pub client_device_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
}

/// Issue a token. `family` continues an existing chain; `None` starts one.
pub async fn issue<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    client_device_id: Uuid,
    family: Option<Uuid>,
    ttl: Duration,
    ip: Option<IpAddr>,
    user_agent: Option<&str>,
) -> sqlx::Result<(String, RefreshRow)> {
    let token = random::token(32);
    let row = sqlx::query_as(
        "INSERT INTO refresh_tokens (id, family_id, user_id, client_device_id, token_hash, expires_at, ip, user_agent)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, family_id, user_id, client_device_id, expires_at, rotated_at, revoked_at",
    )
    .bind(Uuid::now_v7())
    .bind(family.unwrap_or_else(Uuid::now_v7))
    .bind(user_id)
    .bind(client_device_id)
    .bind(random::sha256(token.as_bytes()).to_vec())
    .bind(OffsetDateTime::now_utc() + ttl)
    .bind(ip.map(IpNetwork::from))
    .bind(user_agent.map(|s| s.chars().take(512).collect::<String>()))
    .fetch_one(exec)
    .await?;
    Ok((token, row))
}

/// Look up a token without changing it.
pub async fn peek<'e>(exec: impl PgExecutor<'e>, token: &str) -> sqlx::Result<Option<RefreshRow>> {
    sqlx::query_as(
        "SELECT id, family_id, user_id, client_device_id, expires_at, rotated_at, revoked_at FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(random::sha256(token.as_bytes()).to_vec())
    .fetch_optional(exec)
    .await
}

impl RefreshRow {
    /// Already rotated or revoked: presenting it again is a reuse.
    pub fn is_spent(&self) -> bool {
        self.rotated_at.is_some() || self.revoked_at.is_some()
    }
    /// Past its expiry.
    pub fn is_expired(&self) -> bool {
        self.expires_at <= OffsetDateTime::now_utc()
    }
}

/// Mark a token rotated. Returns `false` if it was already spent (a concurrent presentation won).
pub async fn rotate<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<bool> {
    let n = sqlx::query("UPDATE refresh_tokens SET rotated_at = now() WHERE id = $1 AND rotated_at IS NULL AND revoked_at IS NULL")
        .bind(id)
        .execute(exec)
        .await?
        .rows_affected();
    Ok(n == 1)
}

pub async fn revoke_family<'e>(exec: impl PgExecutor<'e>, family_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .execute(exec)
    .await?
    .rows_affected())
}

pub async fn revoke_for_user<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(exec)
    .await?
    .rows_affected())
}

pub async fn revoke_for_client_device<'e>(
    exec: impl PgExecutor<'e>,
    client_device_id: Uuid,
) -> sqlx::Result<u64> {
    Ok(sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE client_device_id = $1 AND revoked_at IS NULL")
        .bind(client_device_id)
        .execute(exec)
        .await?
        .rows_affected())
}
