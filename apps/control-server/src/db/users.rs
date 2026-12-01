//! Accounts and credentials.

use harbor_proto::api::{UserDto, UserRole, UserStatus};
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{parse_enum, Paging};

/// Account row joined with credential flags.
#[derive(Clone, Debug, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub created_at: OffsetDateTime,
    pub last_login_at: Option<OffsetDateTime>,
    pub totp_enabled: bool,
}

const SELECT: &str = "SELECT u.id, u.email::text AS email, u.display_name, u.role::text AS role, u.status::text AS status,
                      u.created_at, u.last_login_at, (c.totp_enabled_at IS NOT NULL) AS totp_enabled
                      FROM users u LEFT JOIN user_credentials c ON c.user_id = u.id";

impl UserRow {
    pub fn role(&self) -> UserRole {
        parse_enum(&self.role)
    }
    pub fn status(&self) -> UserStatus {
        parse_enum(&self.status)
    }
    pub fn into_dto(self) -> UserDto {
        UserDto {
            role: self.role(),
            status: self.status(),
            id: self.id,
            email: self.email,
            display_name: self.display_name,
            totp_enabled: self.totp_enabled,
            created_at: self.created_at,
            last_login_at: self.last_login_at,
        }
    }
}

pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    email: &str,
    display_name: &str,
    role: UserRole,
) -> sqlx::Result<UserRow> {
    let id = Uuid::now_v7();
    sqlx::query_as(
        "WITH ins AS (INSERT INTO users (id, email, display_name, role, status) VALUES ($1, $2::citext, $3, $4::user_role, 'pending_invite') RETURNING *)
         SELECT u.id, u.email::text AS email, u.display_name, u.role::text AS role, u.status::text AS status, u.created_at, u.last_login_at, false AS totp_enabled FROM ins u",
    )
    .bind(id)
    .bind(email.trim().to_lowercase())
    .bind(display_name.trim())
    .bind(role.as_str())
    .fetch_one(exec)
    .await
}

pub async fn find<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE u.id = $1"))
        .bind(id)
        .fetch_optional(exec)
        .await
}

pub async fn find_by_email<'e>(
    exec: impl PgExecutor<'e>,
    email: &str,
) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(&format!("{SELECT} WHERE u.email = $1::citext"))
        .bind(email.trim())
        .fetch_optional(exec)
        .await
}

pub async fn list<'e>(exec: impl PgExecutor<'e>, paging: Paging) -> sqlx::Result<Vec<UserRow>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE u.id < $1 ORDER BY u.id DESC LIMIT $2"
    ))
    .bind(paging.before_or_max())
    .bind(paging.fetch())
    .fetch_all(exec)
    .await
}

pub async fn count_by_role<'e>(exec: impl PgExecutor<'e>, role: UserRole) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM users WHERE role = $1::user_role")
        .bind(role.as_str())
        .fetch_one(exec)
        .await
}

pub async fn count_active_admins<'e>(exec: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'")
        .fetch_one(exec)
        .await
}

pub async fn update<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    display_name: Option<&str>,
    role: Option<UserRole>,
) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(&format!(
        "WITH upd AS (UPDATE users SET display_name = coalesce($2, display_name), role = coalesce($3::user_role, role), updated_at = now()
                      WHERE id = $1 RETURNING *)
         {}",
        SELECT.replace("FROM users u", "FROM upd u")
    ))
    .bind(id)
    .bind(display_name.map(str::trim))
    .bind(role.map(|r| r.as_str()))
    .fetch_optional(exec)
    .await
}

pub async fn set_status<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    status: UserStatus,
    by: Option<Uuid>,
) -> sqlx::Result<bool> {
    let disabled = status == UserStatus::Disabled;
    let n = sqlx::query(
        "UPDATE users SET status = $2::user_status, updated_at = now(),
                disabled_at = CASE WHEN $3 THEN now() ELSE NULL END,
                disabled_by = CASE WHEN $3 THEN $4 ELSE NULL END
         WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(disabled)
    .bind(by)
    .execute(exec)
    .await?
    .rows_affected();
    Ok(n == 1)
}

pub async fn set_last_login<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Credential row.
#[derive(Clone, Debug, FromRow)]
pub struct CredentialRow {
    pub user_id: Uuid,
    pub password_hash: String,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub totp_enabled_at: Option<OffsetDateTime>,
    pub failed_attempts: i32,
    pub locked_until: Option<OffsetDateTime>,
}

pub async fn credentials<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
) -> sqlx::Result<Option<CredentialRow>> {
    sqlx::query_as("SELECT user_id, password_hash, totp_secret_enc, totp_enabled_at, failed_attempts, locked_until FROM user_credentials WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(exec)
        .await
}

/// Insert or replace the password hash (invite acceptance, password change).
pub async fn set_password<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    password_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO user_credentials (user_id, password_hash) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, password_changed = now(), failed_attempts = 0, locked_until = NULL",
    )
    .bind(user_id)
    .bind(password_hash)
    .execute(exec)
    .await?;
    Ok(())
}

pub async fn set_totp<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    sealed_secret: &[u8],
) -> sqlx::Result<()> {
    sqlx::query("UPDATE user_credentials SET totp_secret_enc = $2, totp_enabled_at = now() WHERE user_id = $1")
        .bind(user_id)
        .bind(sealed_secret)
        .execute(exec)
        .await?;
    Ok(())
}

pub async fn clear_totp<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE user_credentials SET totp_secret_enc = NULL, totp_enabled_at = NULL WHERE user_id = $1")
        .bind(user_id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Everything the password step needs, read in one query so that existing and
/// unknown accounts cost the same number of round trips.
#[derive(Clone, Debug, FromRow)]
pub struct LoginRow {
    pub id: Uuid,
    pub role: String,
    pub status: String,
    pub password_hash: Option<String>,
    pub totp_enabled_at: Option<OffsetDateTime>,
    pub locked_until: Option<OffsetDateTime>,
}

pub async fn find_for_login<'e>(
    exec: impl PgExecutor<'e>,
    email: &str,
) -> sqlx::Result<Option<LoginRow>> {
    sqlx::query_as(
        "SELECT u.id, u.role::text AS role, u.status::text AS status, c.password_hash, c.totp_enabled_at, c.locked_until
         FROM users u LEFT JOIN user_credentials c ON c.user_id = u.id WHERE u.email = $1::citext",
    )
    .bind(email)
    .fetch_optional(exec)
    .await
}

/// Record a failed password step. With `count`, the attempt counts toward the lockout:
/// after `max_failures` the account locks for `lock_minutes`. An active lock is never
/// extended (otherwise anyone could keep an account locked forever), and an expired lock
/// starts a fresh count. Returns `true` if this attempt locked the account.
///
/// Safe to call with an id that matches nothing, so every failure path can call it.
pub async fn record_failed_login<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    count: bool,
    max_failures: i32,
    lock_minutes: i64,
) -> sqlx::Result<bool> {
    let locked_now: Option<bool> = sqlx::query_scalar(
        "WITH before AS (
             SELECT user_id,
                    coalesce(locked_until > now(), false) AS is_locked,
                    CASE WHEN locked_until <= now() THEN 1 ELSE failed_attempts + 1 END AS attempts
             FROM user_credentials WHERE user_id = $1 FOR UPDATE
         )
         UPDATE user_credentials c SET
             failed_attempts = CASE WHEN $2 AND NOT b.is_locked THEN b.attempts ELSE c.failed_attempts END,
             locked_until = CASE WHEN NOT $2 OR b.is_locked THEN c.locked_until
                                 WHEN b.attempts >= $3 THEN now() + make_interval(mins => $4::int)
                                 ELSE NULL END
         FROM before b WHERE c.user_id = b.user_id
         RETURNING ($2 AND NOT b.is_locked AND b.attempts >= $3)",
    )
    .bind(user_id)
    .bind(count)
    .bind(max_failures)
    .bind(lock_minutes as i32)
    .fetch_optional(exec)
    .await?;
    Ok(locked_now.unwrap_or(false))
}

pub async fn reset_failed_logins<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE user_credentials SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(exec)
    .await?;
    Ok(())
}
