//! Developers' machines running the client.

use harbor_proto::{
    api::{ClientDeviceDto, ClientDeviceStatus},
    Key32, PublicKeys,
};
use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::parse_enum;

#[derive(Clone, Debug, FromRow)]
pub struct ClientDeviceRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub signing_pubkey: Vec<u8>,
    pub agreement_pubkey: Vec<u8>,
    pub os_info: Value,
    pub status: String,
    pub created_at: OffsetDateTime,
    pub last_seen_at: Option<OffsetDateTime>,
}

const SELECT: &str = "SELECT id, user_id, name, signing_pubkey, agreement_pubkey, os_info, status::text AS status, created_at, last_seen_at FROM client_devices";

impl ClientDeviceRow {
    pub fn status(&self) -> ClientDeviceStatus {
        parse_enum(&self.status)
    }
    pub fn keys(&self) -> PublicKeys {
        PublicKeys {
            signing: Key32::from_slice(&self.signing_pubkey).expect("32-byte key in database"),
            agreement: Key32::from_slice(&self.agreement_pubkey).expect("32-byte key in database"),
        }
    }
    pub fn into_dto(self) -> ClientDeviceDto {
        ClientDeviceDto {
            keys: self.keys(),
            status: self.status(),
            id: self.id,
            user_id: self.user_id,
            name: self.name,
            os_info: self.os_info,
            created_at: self.created_at,
            last_seen_at: self.last_seen_at,
        }
    }
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// The signing key is already registered to a different account.
    BelongsToOtherUser,
    /// The device was revoked by an administrator.
    Revoked,
}

/// Register a client device or refresh an existing one with the same signing key.
pub async fn register(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
    name: &str,
    keys: &PublicKeys,
    os_info: &Value,
) -> sqlx::Result<Result<ClientDeviceRow, RegisterError>> {
    if let Some(existing) = find_by_signing_key(&mut *conn, &keys.signing).await? {
        if existing.user_id != user_id {
            return Ok(Err(RegisterError::BelongsToOtherUser));
        }
        if existing.status() == ClientDeviceStatus::Revoked {
            return Ok(Err(RegisterError::Revoked));
        }
        let row = sqlx::query_as(&format!(
            "WITH upd AS (UPDATE client_devices SET name = $2, os_info = $3, agreement_pubkey = $4, last_seen_at = now() WHERE id = $1 RETURNING *)
             {}",
        SELECT.replace("FROM client_devices", "FROM upd")
        ))
        .bind(existing.id)
        .bind(name.trim())
        .bind(os_info)
        .bind(keys.agreement.as_bytes().to_vec())
        .fetch_one(&mut *conn)
        .await?;
        return Ok(Ok(row));
    }
    let row = sqlx::query_as(&format!(
        "WITH ins AS (INSERT INTO client_devices (id, user_id, name, signing_pubkey, agreement_pubkey, os_info, last_seen_at)
                      VALUES ($1, $2, $3, $4, $5, $6, now()) RETURNING *)
         {}",
        SELECT.replace("FROM client_devices", "FROM ins")
    ))
    .bind(Uuid::now_v7())
    .bind(user_id)
    .bind(name.trim())
    .bind(keys.signing.as_bytes().to_vec())
    .bind(keys.agreement.as_bytes().to_vec())
    .bind(os_info)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Ok(row))
}

pub async fn find<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> sqlx::Result<Option<ClientDeviceRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE id = $1"))
        .bind(id)
        .fetch_optional(exec)
        .await
}

pub async fn find_by_signing_key<'e>(
    exec: impl PgExecutor<'e>,
    key: &Key32,
) -> sqlx::Result<Option<ClientDeviceRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE signing_pubkey = $1"))
        .bind(key.as_bytes().to_vec())
        .fetch_optional(exec)
        .await
}

pub async fn list_for_user<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
) -> sqlx::Result<Vec<ClientDeviceRow>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE user_id = $1 ORDER BY created_at DESC"
    ))
    .bind(user_id)
    .fetch_all(exec)
    .await
}

pub async fn revoke<'e>(exec: impl PgExecutor<'e>, id: Uuid, by: Uuid) -> sqlx::Result<bool> {
    let n = sqlx::query("UPDATE client_devices SET status = 'revoked', revoked_at = now(), revoked_by = $2 WHERE id = $1 AND status = 'active'")
        .bind(id)
        .bind(by)
        .execute(exec)
        .await?
        .rows_affected();
    Ok(n == 1)
}

pub async fn touch<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE client_devices SET last_seen_at = now() WHERE id = $1")
        .bind(id)
        .execute(exec)
        .await?;
    Ok(())
}
