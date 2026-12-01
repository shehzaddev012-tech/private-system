//! Dashboard counters.

use sqlx::PgExecutor;

pub async fn count_users_active<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM users WHERE status = 'active'")
        .fetch_one(exec)
        .await
}

pub async fn count_developers<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE role = 'developer' AND status <> 'disabled'",
    )
    .fetch_one(exec)
    .await
}

pub async fn count_active_sessions<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE state <> 'ended'")
        .fetch_one(exec)
        .await
}
