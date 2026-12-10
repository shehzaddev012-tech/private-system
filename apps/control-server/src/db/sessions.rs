//! Session records: created when someone asks to connect to a device, resolved once
//! the host answers (or the request times out or the device is offline).

use sqlx::PgExecutor;
use uuid::Uuid;

/// Insert a new session row in the default `requested` state.
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    device_id: Uuid,
    created_by: Uuid,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO sessions (id, device_id, created_by) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(device_id)
        .bind(created_by)
        .execute(exec)
        .await?;
    Ok(id)
}

/// The host accepted: mark the session active.
pub async fn mark_active<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sessions SET state = 'active', started_at = now(), consent_outcome = 'accepted' \
         WHERE id = $1",
    )
    .bind(id)
    .execute(exec)
    .await?;
    Ok(())
}

/// The request ended without a session: declined, timed out, or the device went offline.
pub async fn mark_ended<'e>(exec: impl PgExecutor<'e>, id: Uuid, reason: &str) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sessions SET state = 'ended', ended_at = now(), end_reason = $2, \
         consent_outcome = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(reason)
    .execute(exec)
    .await?;
    Ok(())
}
