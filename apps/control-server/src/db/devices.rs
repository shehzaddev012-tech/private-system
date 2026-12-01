//! Host devices and their policies.

use harbor_proto::{
    api::{DeviceDto, DeviceStatus},
    DevicePolicy, Features, Key32, PublicKeys,
};
use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::parse_enum;

#[derive(Clone, Debug, FromRow)]
pub struct DeviceRow {
    pub id: Uuid,
    pub name: String,
    pub group_id: Option<Uuid>,
    pub signing_pubkey: Vec<u8>,
    pub agreement_pubkey: Vec<u8>,
    pub fingerprint: String,
    pub status: String,
    pub hw_info: Value,
    pub agent_version: Option<String>,
    pub consent: String,
    pub consent_timeout_s: i32,
    pub concurrency: String,
    pub input_lease_ms: i32,
    pub local_priority: bool,
    pub features_allowed: i32,
    pub max_file_mb: i32,
    pub session_ttl_s: i32,
    pub enrolled_at: OffsetDateTime,
    pub last_seen_at: Option<OffsetDateTime>,
}

const SELECT: &str = "SELECT id, name, group_id, signing_pubkey, agreement_pubkey, fingerprint, status::text AS status, hw_info, agent_version,
                      consent::text AS consent, consent_timeout_s, concurrency::text AS concurrency, input_lease_ms, local_priority,
                      features_allowed, max_file_mb, session_ttl_s, enrolled_at, last_seen_at FROM devices";

impl DeviceRow {
    pub fn status(&self) -> DeviceStatus {
        parse_enum(&self.status)
    }
    pub fn keys(&self) -> PublicKeys {
        PublicKeys {
            signing: Key32::from_slice(&self.signing_pubkey).expect("32-byte key in database"),
            agreement: Key32::from_slice(&self.agreement_pubkey).expect("32-byte key in database"),
        }
    }
    pub fn policy(&self) -> DevicePolicy {
        DevicePolicy {
            consent: parse_enum(&self.consent),
            consent_timeout_s: self.consent_timeout_s.max(0) as u32,
            concurrency: parse_enum(&self.concurrency),
            input_lease_ms: self.input_lease_ms.max(0) as u32,
            local_priority: self.local_priority,
            features_allowed: Features::from_db(self.features_allowed),
            max_file_mb: self.max_file_mb.max(0) as u32,
            session_ttl_s: self.session_ttl_s.max(0) as u32,
        }
    }
    /// Build the API view; `online` and the caller's access are supplied by the handler.
    pub fn into_dto(self, online: bool, my_features: Features, my_may_control: bool) -> DeviceDto {
        DeviceDto {
            policy: self.policy(),
            keys: self.keys(),
            status: self.status(),
            id: self.id,
            name: self.name,
            group_id: self.group_id,
            fingerprint: self.fingerprint,
            online,
            last_seen_at: self.last_seen_at,
            hw_info: self.hw_info,
            agent_version: self.agent_version,
            enrolled_at: self.enrolled_at,
            my_features,
            my_may_control,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    name: &str,
    group_id: Option<Uuid>,
    keys: &PublicKeys,
    fingerprint: &str,
    hw_info: &Value,
    agent_version: &str,
    enrolled_by: Option<Uuid>,
) -> sqlx::Result<DeviceRow> {
    sqlx::query_as(&format!(
        "WITH ins AS (INSERT INTO devices (id, name, group_id, signing_pubkey, agreement_pubkey, fingerprint, hw_info, agent_version, enrolled_by)
                      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *)
         {}",
        SELECT.replace("FROM devices", "FROM ins")
    ))
    .bind(Uuid::now_v7())
    .bind(name.trim())
    .bind(group_id)
    .bind(keys.signing.as_bytes().to_vec())
    .bind(keys.agreement.as_bytes().to_vec())
    .bind(fingerprint)
    .bind(hw_info)
    .bind(agent_version)
    .bind(enrolled_by)
    .fetch_one(exec)
    .await
}

pub async fn find<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE id = $1"))
        .bind(id)
        .fetch_optional(exec)
        .await
}

/// Devices matching the filters, newest first (ids are time-ordered).
pub async fn list<'e>(
    exec: impl PgExecutor<'e>,
    group_id: Option<Uuid>,
    status: DeviceStatus,
) -> sqlx::Result<Vec<DeviceRow>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE status = $1::device_status AND ($2::uuid IS NULL OR group_id = $2) ORDER BY name, id"
    ))
    .bind(status.as_str())
    .bind(group_id)
    .fetch_all(exec)
    .await
}

pub async fn update_meta<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    name: Option<&str>,
    group_id: Option<Uuid>,
    clear_group: bool,
) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(&format!(
        "WITH upd AS (UPDATE devices SET name = coalesce($2, name),
                        group_id = CASE WHEN $4 THEN NULL ELSE coalesce($3, group_id) END,
                        updated_at = now()
                      WHERE id = $1 AND status = 'enrolled' RETURNING *)
         {}",
        SELECT.replace("FROM devices", "FROM upd")
    ))
    .bind(id)
    .bind(name.map(str::trim))
    .bind(group_id)
    .bind(clear_group)
    .fetch_optional(exec)
    .await
}

pub async fn update_policy<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    p: &DevicePolicy,
) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(&format!(
        "WITH upd AS (UPDATE devices SET consent = $2::consent_policy, consent_timeout_s = $3, concurrency = $4::concurrency_policy,
                        input_lease_ms = $5, local_priority = $6, features_allowed = $7, max_file_mb = $8, session_ttl_s = $9, updated_at = now()
                      WHERE id = $1 AND status = 'enrolled' RETURNING *)
         {}",
        SELECT.replace("FROM devices", "FROM upd")
    ))
    .bind(id)
    .bind(p.consent.as_str())
    .bind(p.consent_timeout_s as i32)
    .bind(p.concurrency.as_str())
    .bind(p.input_lease_ms as i32)
    .bind(p.local_priority)
    .bind(p.features_allowed.to_db())
    .bind(p.max_file_mb as i32)
    .bind(p.session_ttl_s as i32)
    .fetch_optional(exec)
    .await
}

/// Record a heartbeat or hello.
pub async fn touch<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    hw_info: Option<&Value>,
    agent_version: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices SET last_seen_at = now(), hw_info = coalesce($2, hw_info), agent_version = coalesce($3, agent_version) WHERE id = $1",
    )
    .bind(id)
    .bind(hw_info)
    .bind(agent_version)
    .execute(exec)
    .await?;
    Ok(())
}

pub async fn revoke<'e>(exec: impl PgExecutor<'e>, id: Uuid, by: Uuid) -> sqlx::Result<bool> {
    let n = sqlx::query("UPDATE devices SET status = 'revoked', revoked_at = now(), revoked_by = $2, updated_at = now() WHERE id = $1 AND status = 'enrolled'")
        .bind(id)
        .bind(by)
        .execute(exec)
        .await?
        .rows_affected();
    Ok(n == 1)
}

pub async fn count_enrolled<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM devices WHERE status = 'enrolled'")
        .fetch_one(exec)
        .await
}
