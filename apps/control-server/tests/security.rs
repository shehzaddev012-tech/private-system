//! Regression tests for security fixes: account enumeration and database privileges.

mod common;

use std::time::{Duration, Instant};

use common::*;
use harbor_control::{bind, db::privileges, migrate, Config, MIGRATOR};
use harbor_testkit::{RoleDb, TestDb};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const WRONG: &str = "wrong-wrong-wrong";
/// `Config::for_tests` response floor.
const FLOOR: Duration = Duration::from_millis(1500);

/// Everything an anonymous caller can observe about a login attempt, apart from timing.
#[derive(Debug, PartialEq)]
struct Observed {
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
}

async fn attempt(app: &TestApp, email: &str, password: &str) -> (Observed, Duration) {
    let started = Instant::now();
    let r = app
        .post_json(
            "/auth/login",
            &json!({ "email": email, "password": password }),
        )
        .await;
    let status = r.status().as_u16();
    let mut headers: Vec<(String, String)> = r
        .headers()
        .iter()
        .filter(|(name, _)| !["date", "x-request-id"].contains(&name.as_str()))
        .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or("?").to_owned()))
        .collect();
    headers.sort();
    let body = r.text().await.unwrap();
    let observed = Observed {
        status,
        body,
        headers,
    };
    (observed, started.elapsed())
}

async fn credential_state(app: &TestApp, email: &str) -> (i32, Option<time::OffsetDateTime>) {
    sqlx::query_as(
        "SELECT c.failed_attempts, c.locked_until FROM user_credentials c
         JOIN users u ON u.id = c.user_id WHERE u.email = $1::citext",
    )
    .bind(email)
    .fetch_one(&app.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn login_failures_are_indistinguishable() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    for email in [
        "active@harbor.test",
        "locked@harbor.test",
        "disabled@harbor.test",
    ] {
        let (_, invite) = invite_user(&app, &admin, email, "developer").await;
        assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);
    }
    // Invited but never accepted: no password exists.
    invite_user(&app, &admin, "pending@harbor.test", "developer").await;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE email = 'disabled@harbor.test'")
        .execute(&app.db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE user_credentials SET failed_attempts = 10, locked_until = now() + interval '15 minutes'
         WHERE user_id = (SELECT id FROM users WHERE email = 'locked@harbor.test')",
    )
    .execute(&app.db)
    .await
    .unwrap();
    let lock_before = credential_state(&app, "locked@harbor.test").await;

    let cases = [
        ("unknown account", "nobody@harbor.test", WRONG),
        ("wrong password", "active@harbor.test", WRONG),
        ("locked, right password", "locked@harbor.test", PASSWORD),
        ("locked, wrong password", "locked@harbor.test", WRONG),
        ("disabled, right password", "disabled@harbor.test", PASSWORD),
        ("pending invite", "pending@harbor.test", PASSWORD),
    ];
    let mut observed = Vec::new();
    for (name, email, password) in cases {
        let (o, elapsed) = attempt(&app, email, password).await;
        assert_eq!(o.status, 401, "{name}: {}", o.body);
        assert!(elapsed >= FLOOR, "{name} answered early: {elapsed:?}");
        // The floor dominates: no branch is slow enough to stand out.
        assert!(
            elapsed < FLOOR + Duration::from_millis(750),
            "{name} stood out: {elapsed:?}"
        );
        observed.push((name, o));
    }
    for (name, o) in &observed[1..] {
        assert_eq!(o, &observed[0].1, "{name} differs from an unknown account");
    }

    // An active lock is not extended by further attempts.
    assert_eq!(
        credential_state(&app, "locked@harbor.test").await,
        lock_before
    );
}

#[tokio::test]
async fn successful_logins_also_respect_the_response_floor() {
    let app = TestApp::spawn().await;
    let invite = app.bootstrap_admin().await;
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);
    let (o, elapsed) = attempt(&app, ADMIN_EMAIL, PASSWORD).await;
    assert_eq!(o.status, 200);
    assert!(elapsed >= FLOOR, "{elapsed:?}");
}

#[tokio::test]
async fn tenth_failure_locks_and_an_expired_lock_starts_a_new_count() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let email = "dev@harbor.test";
    let (_, invite) = invite_user(&app, &admin, email, "developer").await;
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);
    sqlx::query(
        "UPDATE user_credentials SET failed_attempts = 9
         WHERE user_id = (SELECT id FROM users WHERE email = 'dev@harbor.test')",
    )
    .execute(&app.db)
    .await
    .unwrap();

    attempt(&app, email, WRONG).await;
    let (count, until) = credential_state(&app, email).await;
    assert_eq!(count, 10);
    assert!(until.is_some_and(|t| t > time::OffsetDateTime::now_utc()));
    assert_eq!(attempt(&app, email, PASSWORD).await.0.status, 401);

    sqlx::query("UPDATE user_credentials SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL")
        .execute(&app.db)
        .await
        .unwrap();
    // One mistake after the lock expires must not lock the account again at once.
    attempt(&app, email, WRONG).await;
    assert_eq!(credential_state(&app, email).await, (1, None));
    assert_eq!(attempt(&app, email, PASSWORD).await.0.status, 200);
}

// ───────────────────────────── database privileges ─────────────────────────────

const INSUFFICIENT_PRIVILEGE: &str = "42501";

struct Layout {
    roles: RoleDb,
    admin: PgPool,
    owner: PgPool,
    app: PgPool,
}

async fn layout() -> Layout {
    let roles = TestDb::with_roles().await.expect("test database");
    migrate(&roles.owner_url, &roles.app_role)
        .await
        .expect("migrate");
    let admin = harbor_control::connect(roles.db.url(), 2).await.unwrap();
    let owner = harbor_control::connect(&roles.owner_url, 2).await.unwrap();
    let app = harbor_control::connect(&roles.app_url, 2).await.unwrap();
    Layout {
        roles,
        admin,
        owner,
        app,
    }
}

/// One row in each history table (and the session it belongs to).
async fn seed_history(l: &Layout) -> Uuid {
    let (user, device, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO users (id, email, display_name) VALUES ($1, 'h@harbor.test', 'h')")
        .bind(user)
        .execute(&l.app)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO devices (id, name, signing_pubkey, agreement_pubkey, fingerprint)
         VALUES ($1, 'd', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), 'fp')",
    )
    .bind(device)
    .execute(&l.app)
    .await
    .unwrap();
    sqlx::query("INSERT INTO sessions (id, device_id, created_by) VALUES ($1, $2, $3)")
        .bind(session)
        .bind(device)
        .bind(user)
        .execute(&l.app)
        .await
        .unwrap();
    for statement in [
        "INSERT INTO audit_log (id, action) VALUES (gen_random_uuid(), 'seed')",
        "INSERT INTO security_events (id, severity, kind) VALUES (gen_random_uuid(), 'info', 'seed')",
    ] {
        sqlx::query(statement).execute(&l.app).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO session_events (id, session_id, kind) VALUES (gen_random_uuid(), $1, 'seed')",
    )
    .bind(session)
    .execute(&l.app)
    .await
    .unwrap();
    session
}

async fn history_counts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM audit_log), (SELECT count(*) FROM security_events), (SELECT count(*) FROM session_events)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn sqlstate(pool: &PgPool, statement: &str) -> String {
    match sqlx::query(statement).execute(pool).await {
        Ok(_) => "succeeded".into(),
        Err(sqlx::Error::Database(e)) => e.code().map(|c| c.into_owned()).unwrap_or_default(),
        Err(e) => panic!("{statement}: {e}"),
    }
}

#[tokio::test]
async fn application_role_cannot_rewrite_history() {
    let l = layout().await;
    let session = seed_history(&l).await;
    let before = history_counts(&l.app).await;
    assert_eq!(before, (1, 1, 1));

    let mut statements: Vec<String> = Vec::new();
    for table in privileges::APPEND_ONLY {
        statements.extend([
            format!("UPDATE {table} SET data = '{{}}'"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
            format!("ALTER TABLE {table} DISABLE TRIGGER ALL"),
            format!("DROP TABLE {table} CASCADE"),
            format!("DROP TRIGGER {table}_no_truncate ON {table}"),
        ]);
    }
    statements.extend([
        "SET session_replication_role = replica".to_owned(),
        format!("SET ROLE \"{}\"", l.roles.owner_role),
        "CREATE TABLE public.shadow (id int)".to_owned(),
        "CREATE OR REPLACE FUNCTION public.reject_modification() RETURNS trigger AS 'BEGIN RETURN NEW; END' LANGUAGE plpgsql".to_owned(),
        "DELETE FROM sessions".to_owned(),
        "DELETE FROM users".to_owned(),
    ]);
    for statement in &statements {
        assert_eq!(
            sqlstate(&l.app, statement).await,
            INSUFFICIENT_PRIVILEGE,
            "{statement}"
        );
    }
    // Granting itself more is a no-op in PostgreSQL (a warning, not an error).
    let _ = sqlx::query(&format!(
        "GRANT UPDATE, DELETE ON audit_log TO \"{}\"",
        l.roles.app_role
    ))
    .execute(&l.app)
    .await;
    assert_eq!(
        sqlstate(&l.app, "DELETE FROM audit_log").await,
        INSUFFICIENT_PRIVILEGE
    );
    assert_eq!(history_counts(&l.app).await, before);

    // Even the owner is stopped by the triggers, and no cascade removes session history.
    for table in privileges::APPEND_ONLY {
        for statement in [
            format!("UPDATE {table} SET data = '{{}}'"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
        ] {
            let err = sqlx::query(&statement).execute(&l.owner).await.unwrap_err();
            assert!(
                err.to_string().contains("append-only"),
                "{statement}: {err}"
            );
        }
    }
    assert!(sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session)
        .execute(&l.owner)
        .await
        .is_err());
    assert_eq!(history_counts(&l.app).await, before);
}

#[tokio::test]
async fn history_timestamps_come_from_the_database() {
    let l = layout().await;
    sqlx::query("INSERT INTO audit_log (id, at, action) VALUES (gen_random_uuid(), '2001-01-01', 'backdated')")
        .execute(&l.app)
        .await
        .unwrap();
    let at: time::OffsetDateTime = sqlx::query_scalar("SELECT at FROM audit_log")
        .fetch_one(&l.app)
        .await
        .unwrap();
    assert!(
        (time::OffsetDateTime::now_utc() - at).abs() < time::Duration::minutes(1),
        "{at}"
    );
}

#[tokio::test]
async fn every_table_has_an_explicit_privilege_decision() {
    let l = layout().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' AND tablename <> '_sqlx_migrations'",
    )
    .fetch_all(&l.owner)
    .await
    .unwrap();
    let mut tables: Vec<&str> = tables.iter().map(String::as_str).collect();
    let mut listed: Vec<&str> = privileges::READ_WRITE
        .iter()
        .chain(privileges::APPEND_ONLY)
        .copied()
        .collect();
    tables.sort_unstable();
    listed.sort_unstable();
    assert_eq!(tables, listed);
}

/// Error from starting the server on `url`, or `None` if it would start.
async fn start_error(url: &str) -> Option<String> {
    let keys = tempfile::tempdir().unwrap();
    let pool = harbor_control::connect(url, 1).await.unwrap();
    let config = Config::for_tests(url.to_owned(), keys.path().to_path_buf());
    bind(config, pool).await.err().map(|e| format!("{e:#}"))
}

#[tokio::test]
async fn server_refuses_to_start_with_a_stronger_database_connection() {
    let l = layout().await;
    assert_eq!(start_error(&l.roles.app_url).await, None);

    let superuser = start_error(l.roles.db.url()).await.expect("superuser");
    assert!(superuser.contains("superuser"), "{superuser}");
    let owner = start_error(&l.roles.owner_url).await.expect("owner");
    assert!(owner.contains("alter history"), "{owner}");

    let app = &l.roles.app_role;
    let cases = [
        (
            format!("GRANT UPDATE (action) ON audit_log TO \"{app}\""),
            format!("REVOKE UPDATE (action) ON audit_log FROM \"{app}\""),
            "alter history in audit_log",
        ),
        (
            format!("GRANT DELETE ON security_events TO \"{app}\""),
            format!("REVOKE DELETE ON security_events FROM \"{app}\""),
            "alter history in security_events",
        ),
        (
            format!("GRANT \"{}\" TO \"{app}\"", l.roles.owner_role),
            format!("REVOKE \"{}\" FROM \"{app}\"", l.roles.owner_role),
            "member of other roles",
        ),
        (
            "ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only".to_owned(),
            "ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only".to_owned(),
            "trigger on audit_log",
        ),
    ];
    for (weaken, restore, expected) in cases {
        sqlx::query(&weaken).execute(&l.admin).await.unwrap();
        let err = start_error(&l.roles.app_url).await.expect(expected);
        assert!(err.contains(expected), "{weaken}: {err}");
        sqlx::query(&restore).execute(&l.admin).await.unwrap();
        assert_eq!(start_error(&l.roles.app_url).await, None, "after {restore}");
    }
}

#[tokio::test]
async fn migrate_removes_stray_privileges_and_refuses_unsafe_roles() {
    let l = layout().await;
    let app = &l.roles.app_role;
    sqlx::query(&format!("GRANT ALL ON audit_log, users TO \"{app}\""))
        .execute(&l.owner)
        .await
        .unwrap();
    assert!(start_error(&l.roles.app_url).await.is_some());
    migrate(&l.roles.owner_url, app)
        .await
        .expect("re-run migrate");
    assert_eq!(start_error(&l.roles.app_url).await, None);
    assert_eq!(
        sqlstate(&l.app, "DELETE FROM users").await,
        INSUFFICIENT_PRIVILEGE
    );

    for bad in [
        l.roles.owner_role.as_str(),
        "no_such_role",
        "x\"; DROP TABLE users; --",
    ] {
        assert!(privileges::provision(&l.owner, bad).await.is_err(), "{bad}");
    }
}

#[tokio::test]
async fn server_refuses_to_start_on_an_unmigrated_database() {
    let roles = TestDb::with_roles().await.unwrap();
    let err = start_error(&roles.app_url).await.expect("unmigrated");
    assert!(err.contains("harbor-control migrate"), "{err}");

    // Behind by one migration is also refused.
    migrate(&roles.owner_url, &roles.app_role).await.unwrap();
    let owner = harbor_control::connect(&roles.owner_url, 1).await.unwrap();
    let latest = MIGRATOR.iter().map(|m| m.version).max().unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(latest)
        .execute(&owner)
        .await
        .unwrap();
    let err = start_error(&roles.app_url).await.expect("stale schema");
    assert!(err.contains("not applied"), "{err}");
}
