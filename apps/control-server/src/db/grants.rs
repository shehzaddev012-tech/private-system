//! Access grants: `(user | role) × (device | group) × features`.

use harbor_proto::{
    api::{GrantDto, GrantObject, GrantSubject, UserRole},
    Features,
};
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::parse_enum;

#[derive(Clone, Debug, FromRow)]
pub struct GrantRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub role: Option<String>,
    pub device_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub features: i32,
    pub may_control: bool,
    pub expires_at: Option<OffsetDateTime>,
    pub granted_by: Uuid,
    pub granted_at: OffsetDateTime,
    pub note: String,
}

const SELECT: &str = "SELECT id, user_id, role::text AS role, device_id, group_id, features, may_control, expires_at, granted_by, granted_at, note FROM grants";

impl GrantRow {
    pub fn subject(&self) -> GrantSubject {
        match (self.user_id, &self.role) {
            (Some(user_id), _) => GrantSubject::User { user_id },
            (None, Some(role)) => GrantSubject::Role {
                role: parse_enum::<UserRole>(role),
            },
            (None, None) => unreachable!("grants CHECK constraint guarantees a subject"),
        }
    }
    pub fn object(&self) -> GrantObject {
        match (self.device_id, self.group_id) {
            (Some(device_id), _) => GrantObject::Device { device_id },
            (None, Some(group_id)) => GrantObject::Group { group_id },
            (None, None) => unreachable!("grants CHECK constraint guarantees an object"),
        }
    }
    pub fn features(&self) -> Features {
        Features::from_db(self.features)
    }
    pub fn into_dto(self) -> GrantDto {
        GrantDto {
            subject: self.subject(),
            object: self.object(),
            features: self.features(),
            id: self.id,
            may_control: self.may_control,
            expires_at: self.expires_at,
            granted_by: self.granted_by,
            granted_at: self.granted_at,
            note: self.note,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    subject: GrantSubject,
    object: GrantObject,
    features: Features,
    may_control: bool,
    expires_at: Option<OffsetDateTime>,
    granted_by: Uuid,
    note: &str,
) -> sqlx::Result<GrantRow> {
    let (user_id, role) = match subject {
        GrantSubject::User { user_id } => (Some(user_id), None),
        GrantSubject::Role { role } => (None, Some(role.as_str())),
    };
    let (device_id, group_id) = match object {
        GrantObject::Device { device_id } => (Some(device_id), None),
        GrantObject::Group { group_id } => (None, Some(group_id)),
    };
    sqlx::query_as(&format!(
        "WITH ins AS (INSERT INTO grants (id, user_id, role, device_id, group_id, features, may_control, expires_at, granted_by, note)
                      VALUES ($1, $2, $3::user_role, $4, $5, $6, $7, $8, $9, $10) RETURNING *)
         {}",
        SELECT.replace("FROM grants", "FROM ins")
    ))
    .bind(Uuid::now_v7())
    .bind(user_id)
    .bind(role)
    .bind(device_id)
    .bind(group_id)
    .bind(features.to_db())
    .bind(may_control)
    .bind(expires_at)
    .bind(granted_by)
    .bind(note.trim())
    .fetch_one(exec)
    .await
}

pub async fn find<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<Option<GrantRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE id = $1 AND revoked_at IS NULL"))
        .bind(id)
        .fetch_optional(exec)
        .await
}

/// Live (unrevoked) grants, optionally filtered. Expired grants are included so admins can see them; `authz` filters by time.
pub async fn list<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Option<Uuid>,
    device_id: Option<Uuid>,
    group_id: Option<Uuid>,
) -> sqlx::Result<Vec<GrantRow>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE revoked_at IS NULL
           AND ($1::uuid IS NULL OR user_id = $1)
           AND ($2::uuid IS NULL OR device_id = $2)
           AND ($3::uuid IS NULL OR group_id = $3)
         ORDER BY granted_at DESC, id DESC"
    ))
    .bind(user_id)
    .bind(device_id)
    .bind(group_id)
    .fetch_all(exec)
    .await
}

/// Every live grant that could apply to `user_id` with `role`: by user or by role, on any object.
pub async fn live_for_subject<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    role: UserRole,
) -> sqlx::Result<Vec<GrantRow>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
           AND (user_id = $1 OR role = $2::user_role)"
    ))
    .bind(user_id)
    .bind(role.as_str())
    .fetch_all(exec)
    .await
}

pub async fn revoke<'e>(exec: impl PgExecutor<'e>, id: Uuid, by: Uuid) -> sqlx::Result<bool> {
    let n = sqlx::query("UPDATE grants SET revoked_at = now(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL")
        .bind(id)
        .bind(by)
        .execute(exec)
        .await?
        .rows_affected();
    Ok(n == 1)
}
