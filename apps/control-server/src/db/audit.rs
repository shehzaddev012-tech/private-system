//! Read side of the audit log and security events.

use harbor_proto::api::{
    AuditEntryDto, AuditQuery, SecurityEventDto, SecurityEventQuery, Severity,
};
use ipnetwork::IpNetwork;
use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{parse_enum, Paging};

#[derive(Clone, Debug, FromRow)]
pub struct AuditRow {
    pub id: Uuid,
    pub at: OffsetDateTime,
    pub actor_user: Option<Uuid>,
    pub actor_device: Option<Uuid>,
    pub actor_ip: Option<IpNetwork>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<Uuid>,
    pub data: Value,
    pub request_id: Option<Uuid>,
}

impl AuditRow {
    pub fn into_dto(self) -> AuditEntryDto {
        AuditEntryDto {
            id: self.id,
            at: self.at,
            actor_user_id: self.actor_user,
            actor_device_id: self.actor_device,
            actor_ip: self.actor_ip.map(|n| n.ip().to_string()),
            action: self.action,
            target_type: self.target_type,
            target_id: self.target_id,
            data: self.data,
            request_id: self.request_id,
        }
    }
}

pub async fn list_audit<'e>(
    exec: impl PgExecutor<'e>,
    q: &AuditQuery,
    paging: Paging,
) -> sqlx::Result<Vec<AuditRow>> {
    sqlx::query_as(
        "SELECT id, at, actor_user, actor_device, actor_ip, action, target_type, target_id, data, request_id FROM audit_log
         WHERE id < $1
           AND ($2::uuid IS NULL OR actor_user = $2)
           AND ($3::text IS NULL OR target_type = $3)
           AND ($4::uuid IS NULL OR target_id = $4)
           AND ($5::text IS NULL OR action LIKE $5 || '%')
           AND ($6::timestamptz IS NULL OR at >= $6)
           AND ($7::timestamptz IS NULL OR at <= $7)
         ORDER BY id DESC LIMIT $8",
    )
    .bind(paging.before_or_max())
    .bind(q.actor_user_id)
    .bind(&q.target_type)
    .bind(q.target_id)
    .bind(&q.action)
    .bind(q.from)
    .bind(q.to)
    .bind(paging.fetch())
    .fetch_all(exec)
    .await
}

#[derive(Clone, Debug, FromRow)]
pub struct SecurityRow {
    pub id: Uuid,
    pub at: OffsetDateTime,
    pub severity: String,
    pub kind: String,
    pub user_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub ip: Option<IpNetwork>,
    pub data: Value,
}

impl SecurityRow {
    pub fn into_dto(self) -> SecurityEventDto {
        SecurityEventDto {
            severity: parse_enum(&self.severity),
            id: self.id,
            at: self.at,
            kind: self.kind,
            user_id: self.user_id,
            device_id: self.device_id,
            ip: self.ip.map(|n| n.ip().to_string()),
            data: self.data,
        }
    }
}

pub async fn list_security<'e>(
    exec: impl PgExecutor<'e>,
    q: &SecurityEventQuery,
    paging: Paging,
) -> sqlx::Result<Vec<SecurityRow>> {
    // Severity ordering relies on the enum declaration order (info < warning < critical).
    let min = q.min_severity.unwrap_or(Severity::Info);
    sqlx::query_as(
        "SELECT id, at, severity::text AS severity, kind, user_id, device_id, ip, data FROM security_events
         WHERE id < $1 AND severity >= $2::security_severity AND ($3::timestamptz IS NULL OR at >= $3)
         ORDER BY id DESC LIMIT $4",
    )
    .bind(paging.before_or_max())
    .bind(min.as_str())
    .bind(q.from)
    .bind(paging.fetch())
    .fetch_all(exec)
    .await
}

pub async fn count_security_since<'e>(
    exec: impl PgExecutor<'e>,
    severity: Severity,
    since: OffsetDateTime,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE severity = $1::security_severity AND at >= $2",
    )
    .bind(severity.as_str())
    .bind(since)
    .fetch_one(exec)
    .await
}
