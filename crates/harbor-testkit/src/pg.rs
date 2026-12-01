//! Per-test PostgreSQL databases.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
};

use anyhow::{Context, Result};
use postgresql_embedded::{PostgreSQL, Settings, VersionReq};
use rand::{distributions::Alphanumeric, Rng};
use sqlx::{migrate::Migrator, postgres::PgPoolOptions, PgPool};

/// Environment variable naming an existing server to create test databases on.
pub const ENV_DATABASE_URL: &str = "HARBOR_TEST_DATABASE_URL";

/// PostgreSQL major.minor.patch used by the embedded server.
const EMBEDDED_VERSION: &str = "=16.4.0";

/// A database created for one test. Keeps the embedded server alive while it exists.
pub struct TestDb {
    url: String,
    name: String,
    _server: Option<Arc<Embedded>>,
}

/// Embedded server handle; dropping it stops the server and removes its data directory.
struct Embedded {
    pg: PostgreSQL,
}

impl Drop for Embedded {
    fn drop(&mut self) {
        // `PostgreSQL` stops the server and removes the temporary data directory on drop.
        tracing::debug!("stopping embedded postgres");
    }
}

static SERVER: Mutex<Weak<Embedded>> = Mutex::new(Weak::new());
/// Serialises server start-up so concurrent tests share one download and one server.
static SETUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl TestDb {
    /// Create an empty database (no migrations).
    pub async fn new() -> Result<Self> {
        let name = format!("harbor_t_{}", random_suffix());
        if let Ok(base) = std::env::var(ENV_DATABASE_URL) {
            let admin = PgPoolOptions::new()
                .max_connections(1)
                .connect(&base)
                .await
                .context("connect to test server")?;
            sqlx::query(&format!("CREATE DATABASE \"{name}\""))
                .execute(&admin)
                .await
                .context("create test database")?;
            admin.close().await;
            return Ok(Self {
                url: replace_db_name(&base, &name)?,
                name,
                _server: None,
            });
        }
        let server = embedded().await?;
        server
            .pg
            .create_database(&name)
            .await
            .context("create embedded test database")?;
        let url = server.pg.settings().url(&name);
        Ok(Self {
            url,
            name,
            _server: Some(server),
        })
    }

    /// Create a database and run `migrator` on it.
    pub async fn migrated(migrator: &Migrator) -> Result<Self> {
        let db = Self::new().await?;
        let pool = db.pool().await?;
        migrator.run(&pool).await.context("run migrations")?;
        pool.close().await;
        Ok(db)
    }

    /// A database laid out like production: a non-superuser role that owns it (for
    /// migrations) and a separate login role with no privileges yet (for the server).
    /// Role names and passwords are random; [`TestDb::url`] stays the administrator URL.
    pub async fn with_roles() -> Result<RoleDb> {
        let db = Self::new().await?;
        let admin = db.pool().await?;
        let suffix = random_suffix();
        let owner = format!("harbor_owner_{suffix}");
        let app = format!("harbor_app_{suffix}");
        let (owner_password, app_password) = (random_suffix(), random_suffix());
        for statement in [
            format!("CREATE ROLE \"{owner}\" LOGIN PASSWORD '{owner_password}'"),
            format!("CREATE ROLE \"{app}\" LOGIN PASSWORD '{app_password}'"),
            format!("ALTER DATABASE \"{}\" OWNER TO \"{owner}\"", db.name),
        ] {
            sqlx::query(&statement)
                .execute(&admin)
                .await
                .context("create test roles")?;
        }
        admin.close().await;
        Ok(RoleDb {
            owner_url: replace_credentials(&db.url, &owner, &owner_password)?,
            app_url: replace_credentials(&db.url, &app, &app_password)?,
            owner_role: owner,
            app_role: app,
            db,
        })
    }

    /// Connection URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Database name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Open a small pool.
    pub async fn pool(&self) -> Result<PgPool> {
        PgPoolOptions::new()
            .max_connections(5)
            .connect(&self.url)
            .await
            .context("connect to test database")
    }
}

/// See [`TestDb::with_roles`].
pub struct RoleDb {
    /// The database; its URL has administrator rights.
    pub db: TestDb,
    /// Connects as the schema owner.
    pub owner_url: String,
    /// Connects as the application role.
    pub app_url: String,
    /// Name of the owner role.
    pub owner_role: String,
    /// Name of the application role.
    pub app_role: String,
}

fn replace_credentials(url: &str, user: &str, password: &str) -> Result<String> {
    let (scheme, rest) = url
        .split_once("://")
        .context("database url has no scheme")?;
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    Ok(format!("{scheme}://{user}:{password}@{host}"))
}

/// The binaries project publishes Windows builds only for the MSVC target triple. When this
/// crate is compiled for `x86_64-pc-windows-gnu` (developer machines without the Windows SDK),
/// accept the MSVC archive instead: PostgreSQL's executables do not care which toolchain built
/// the test harness.
#[cfg(all(windows, target_env = "gnu"))]
fn register_asset_matcher() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        postgresql_archive::matcher::registry::register(
            |url| Ok(url == postgresql_archive::configuration::theseus::URL),
            |_url, name, version| {
                Ok(name == format!("postgresql-{version}-x86_64-pc-windows-msvc.tar.gz"))
            },
        )
        .expect("register postgres asset matcher");
    });
}

#[cfg(not(all(windows, target_env = "gnu")))]
fn register_asset_matcher() {}

async fn embedded() -> Result<Arc<Embedded>> {
    if let Some(existing) = SERVER.lock().expect("server lock").upgrade() {
        return Ok(existing);
    }
    let _guard = SETUP.lock().await;
    if let Some(existing) = SERVER.lock().expect("server lock").upgrade() {
        return Ok(existing);
    }
    register_asset_matcher();
    let cache = cache_dir();
    let settings = Settings {
        version: VersionReq::parse(EMBEDDED_VERSION).expect("valid version requirement"),
        installation_dir: cache.join("install"),
        data_dir: cache
            .join("data")
            .join(format!("{}-{}", std::process::id(), random_suffix())),
        temporary: true,
        port: free_port()?,
        password: random_suffix(),
        ..Settings::default()
    };
    let mut pg = PostgreSQL::new(settings);
    pg.setup()
        .await
        .context("set up embedded postgres (first run downloads the binaries)")?;
    pg.start().await.context("start embedded postgres")?;
    let server = Arc::new(Embedded { pg });
    *SERVER.lock().expect("server lock") = Arc::downgrade(&server);
    Ok(server)
}

fn cache_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HARBOR_TEST_PG_DIR") {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_CACHE_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("harbor-test-pg")
}

fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).context("bind ephemeral port")?;
    Ok(l.local_addr()?.port())
}

fn random_suffix() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(12)
        .map(|c| (c as char).to_ascii_lowercase())
        .collect()
}

fn replace_db_name(url: &str, name: &str) -> Result<String> {
    // postgres://user:pass@host:port/dbname?params
    let (head, tail) = url.rsplit_once('/').context("database url has no path")?;
    let params = tail
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    Ok(format!("{head}/{name}{params}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_credentials() {
        for url in [
            "postgres://u:p%40x@h:5432/db?a=b",
            "postgres://h:5432/db?a=b",
        ] {
            assert_eq!(
                replace_credentials(url, "n", "s").unwrap(),
                "postgres://n:s@h:5432/db?a=b"
            );
        }
    }

    #[test]
    fn replaces_database_name_keeping_params() {
        assert_eq!(
            replace_db_name("postgres://u:p@h:5432/old?sslmode=disable", "new").unwrap(),
            "postgres://u:p@h:5432/new?sslmode=disable"
        );
        assert_eq!(
            replace_db_name("postgres://u:p@h/old", "new").unwrap(),
            "postgres://u:p@h/new"
        );
    }
}
