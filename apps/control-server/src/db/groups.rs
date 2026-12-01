//! Device groups.

use harbor_proto::api::GroupDto;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Debug, FromRow)]
pub struct GroupRow {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub created_at: OffsetDateTime,
    pub device_count: i64,
}

const SELECT: &str = "SELECT g.id, g.name::text AS name, g.description, g.created_at,
                      (SELECT count(*) FROM devices d WHERE d.group_id = g.id AND d.status = 'enrolled') AS device_count
                      FROM device_groups g";

impl GroupRow {
    pub fn into_dto(self) -> GroupDto {
        GroupDto {
            id: self.id,
            name: self.name,
            description: self.description,
            created_at: self.created_at,
            device_count: self.device_count,
        }
    }
}

pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    name: &str,
    description: &str,
) -> sqlx::Result<GroupRow> {
    sqlx::query_as(&format!(
        "WITH ins AS (INSERT INTO device_groups (id, name, description) VALUES ($1, $2::citext, $3) RETURNING *)
         {}",
        SELECT.replace("FROM device_groups g", "FROM ins g")
    ))
    .bind(Uuid::now_v7())
    .bind(name.trim())
    .bind(description.trim())
    .fetch_one(exec)
    .await
}

pub async fn find<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<Option<GroupRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE g.id = $1"))
        .bind(id)
        .fetch_optional(exec)
        .await
}

pub async fn list<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<Vec<GroupRow>> {
    sqlx::query_as(&format!("{SELECT} ORDER BY g.name"))
        .fetch_all(exec)
        .await
}

pub async fn update<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    name: &str,
    description: &str,
) -> sqlx::Result<Option<GroupRow>> {
    sqlx::query_as(&format!(
        "WITH upd AS (UPDATE device_groups SET name = $2::citext, description = $3 WHERE id = $1 RETURNING *)
         {}",
        SELECT.replace("FROM device_groups g", "FROM upd g")
    ))
    .bind(id)
    .bind(name.trim())
    .bind(description.trim())
    .fetch_optional(exec)
    .await
}

/// Delete a group. Devices are detached (`group_id` becomes NULL); grants on the group are removed by cascade.
pub async fn delete<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query("DELETE FROM device_groups WHERE id = $1")
        .bind(id)
        .execute(exec)
        .await?
        .rows_affected()
        == 1)
}
