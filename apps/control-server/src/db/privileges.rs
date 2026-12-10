//! Database role separation.
//!
//! Two roles are used. The **owner** role owns the schema and is used only by
//! `harbor-control migrate`. The **application** role is what the server connects
//! as: it owns nothing and can only read and append to the history tables.
//! [`provision`] grants the application role its privileges and
//! [`verify_runtime`] refuses to run with anything stronger.

use anyhow::{bail, Context, Result};
use sqlx::{migrate::Migrator, PgPool, Row};

/// Tables whose rows may be added but never changed or removed.
pub const APPEND_ONLY: &[&str] = &["audit_log", "security_events", "session_events"];

/// Tables the application reads, inserts into and updates.
pub const READ_WRITE: &[&str] = &[
    "users",
    "user_credentials",
    "user_invites",
    "client_devices",
    "refresh_tokens",
    "device_groups",
    "devices",
    "enrollment_tokens",
    "connect_codes",
    "grants",
    "sessions",
    "session_participants",
    "relays",
    "signing_keys",
];

/// Tables the application may also delete from.
pub const DELETABLE: &[&str] = &["device_groups"];

/// Triggers on each history table: no update/delete, no truncate, server-side timestamp.
const TRIGGERS_PER_APPEND_ONLY_TABLE: i64 = 3;

/// Role names are interpolated into SQL, so only plain identifiers are accepted.
fn check_role_name(role: &str) -> Result<()> {
    let mut chars = role.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    if !first_ok
        || role.len() > 63
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        bail!("database role name must match [a-z_][a-z0-9_]{{0,62}}");
    }
    Ok(())
}

/// Grant `role` exactly the privileges the server needs, removing any others on
/// the tables. Run as the schema owner after migrations. Idempotent.
pub async fn provision(owner: &PgPool, role: &str) -> Result<()> {
    check_role_name(role)?;
    let row = sqlx::query(
        "SELECT rolsuper, rolname = current_user AS is_current FROM pg_roles WHERE rolname = $1",
    )
    .bind(role)
    .fetch_optional(owner)
    .await?
    .with_context(|| format!("database role `{role}` does not exist; create it first"))?;
    if row.get::<bool, _>("rolsuper") || row.get::<bool, _>("is_current") {
        bail!("the application role `{role}` must be a separate, non-superuser role");
    }

    let list = |tables: &[&str]| tables.join(", ");
    let statements = [
        format!("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM \"{role}\""),
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC".to_owned(),
        format!("REVOKE ALL ON SCHEMA public FROM \"{role}\""),
        format!("GRANT USAGE ON SCHEMA public TO \"{role}\""),
        format!("GRANT SELECT ON _sqlx_migrations TO \"{role}\""),
        format!(
            "GRANT SELECT, INSERT, UPDATE ON {} TO \"{role}\"",
            list(READ_WRITE)
        ),
        format!("GRANT DELETE ON {} TO \"{role}\"", list(DELETABLE)),
        format!(
            "GRANT SELECT, INSERT ON {} TO \"{role}\"",
            list(APPEND_ONLY)
        ),
    ];
    let mut tx = owner.begin().await?;
    for statement in &statements {
        sqlx::query(statement)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("provision application role: {statement}"))?;
    }
    tx.commit().await?;
    Ok(())
}

/// Fail unless every embedded migration has been applied, unchanged.
async fn verify_schema(pool: &PgPool, migrator: &Migrator) -> Result<()> {
    let applied: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations WHERE success")
            .fetch_all(pool)
            .await
            .context("cannot read the schema version; run `harbor-control migrate` first")?;
    for wanted in migrator.iter() {
        match applied.iter().find(|(v, _)| *v == wanted.version) {
            None => bail!(
                "migration {} is not applied; run `harbor-control migrate`",
                wanted.version
            ),
            Some((_, checksum)) if checksum.as_slice() != wanted.checksum.as_ref() => bail!(
                "migration {} differs from the one this build was compiled with",
                wanted.version
            ),
            Some(_) => {}
        }
    }
    Ok(())
}

/// Refuse to serve with a database connection that could rewrite history.
pub async fn verify_runtime(pool: &PgPool, migrator: &Migrator) -> Result<()> {
    verify_schema(pool, migrator).await?;
    let mut problems: Vec<String> = Vec::new();

    let role = sqlx::query(
        "SELECT current_user = session_user AS same_user,
                r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication AS elevated,
                EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) AS has_memberships,
                EXISTS (SELECT 1 FROM pg_database d WHERE d.datname = current_database() AND d.datdba = r.oid) AS owns_database,
                has_schema_privilege(current_user, 'public', 'CREATE') AS can_create,
                EXISTS (SELECT 1 FROM pg_class c WHERE c.relowner = r.oid AND c.relnamespace = 'public'::regnamespace)
                  OR EXISTS (SELECT 1 FROM pg_proc p WHERE p.proowner = r.oid AND p.pronamespace = 'public'::regnamespace)
                  AS owns_objects
         FROM pg_roles r WHERE r.rolname = session_user",
    )
    .fetch_one(pool)
    .await?;
    if !role.get::<bool, _>("same_user") {
        problems.push("the session switched role after connecting".into());
    }
    for (column, problem) in [
        (
            "elevated",
            "the role is a superuser or has elevated attributes",
        ),
        ("has_memberships", "the role is a member of other roles"),
        ("owns_database", "the role owns the database"),
        ("can_create", "the role can create objects in the schema"),
        ("owns_objects", "the role owns tables or functions"),
    ] {
        if role.get::<bool, _>(column) {
            problems.push(problem.into());
        }
    }

    for table in APPEND_ONLY {
        let row = sqlx::query(
            "SELECT has_table_privilege(current_user, $1, 'SELECT')
                      AND has_table_privilege(current_user, $1, 'INSERT') AS usable,
                    has_table_privilege(current_user, $1, 'UPDATE')
                      OR has_any_column_privilege(current_user, $1, 'UPDATE')
                      OR has_table_privilege(current_user, $1, 'DELETE')
                      OR has_table_privilege(current_user, $1, 'TRUNCATE')
                      OR has_table_privilege(current_user, $1, 'TRIGGER') AS too_strong,
                    (SELECT count(*) FROM pg_trigger t
                      WHERE t.tgrelid = $1::regclass AND NOT t.tgisinternal AND t.tgenabled IN ('O', 'A')) AS triggers",
        )
        .bind(format!("public.{table}"))
        .fetch_one(pool)
        .await?;
        if !row.get::<bool, _>("usable") {
            problems.push(format!("the role cannot read and append to {table}"));
        }
        if row.get::<bool, _>("too_strong") {
            problems.push(format!("the role can alter history in {table}"));
        }
        if row.get::<i64, _>("triggers") < TRIGGERS_PER_APPEND_ONLY_TABLE {
            problems.push(format!(
                "a protective trigger on {table} is missing or disabled"
            ));
        }
    }

    if !problems.is_empty() {
        bail!(
            "refusing to run with this database connection: {}. Connect as the restricted application role.",
            problems.join("; ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names_are_restricted_to_plain_identifiers() {
        for ok in ["harbor_app", "_a", "app2"] {
            check_role_name(ok).unwrap();
        }
        let long = "a".repeat(64);
        for bad in ["", "2app", "App", "a b", "a\"; DROP TABLE users; --", &long] {
            assert!(check_role_name(bad).is_err(), "{bad}");
        }
    }
}
