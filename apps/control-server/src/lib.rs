//! Harbor control plane library. The binary in `main.rs` is a thin CLI over
//! [`run`], [`bootstrap`] and key generation; everything else lives here so
//! integration tests can start the server in-process.

#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]

pub mod api;
pub mod audit;
pub mod auth;
pub mod authz;
pub mod config;
pub mod db;
pub mod error;
pub mod keys;
pub mod state;
pub mod store;
pub mod ws;

use std::net::SocketAddr;

use anyhow::{Context, Result};
use sqlx::{migrate::Migrator, postgres::PgPoolOptions, PgPool};
use tokio::net::TcpListener;

pub use config::Config;
pub use state::AppState;

/// Embedded migrations from `migrations/`.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Connect to the database.
pub async fn connect(database_url: &str, max_connections: u32) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(database_url)
        .await
        .context("connect to PostgreSQL")
}

/// Apply pending migrations as the schema owner and grant the application role its
/// restricted privileges. This is the only operation that uses the owner connection.
pub async fn migrate(owner_database_url: &str, app_role: &str) -> Result<()> {
    let owner = connect(owner_database_url, 1).await?;
    MIGRATOR.run(&owner).await.context("apply migrations")?;
    db::privileges::provision(&owner, app_role).await?;
    owner.close().await;
    Ok(())
}

/// A bound listener plus the router, ready to serve. Returned separately so
/// tests can learn the ephemeral port before serving.
pub struct Bound {
    /// Listener bound to `config.bind`.
    pub listener: TcpListener,
    /// Address actually bound (useful when the port was 0).
    pub addr: SocketAddr,
    /// Shared state.
    pub state: AppState,
}

/// Bind the configured address and build state. Fails if the schema is out of date or
/// the database connection is able to rewrite the audit history.
pub async fn bind(config: Config, pool: PgPool) -> Result<Bound> {
    db::privileges::verify_runtime(&pool, &MIGRATOR).await?;
    let state = AppState::new(config, pool).await?;
    let listener = TcpListener::bind(state.config.bind)
        .await
        .context("bind listen address")?;
    let addr = listener.local_addr()?;
    Ok(Bound {
        listener,
        addr,
        state,
    })
}

/// Serve until `shutdown` resolves.
pub async fn serve(
    bound: Bound,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let app = api::router(bound.state.clone());
    tracing::info!(addr = %bound.addr, "harbor-control listening");
    axum::serve(
        bound.listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("serve")?;
    Ok(())
}

/// Connect, bind and serve until Ctrl-C / SIGTERM.
pub async fn run(config: Config) -> Result<()> {
    let pool = connect(&config.database_url, config.db_max_connections).await?;
    let bound = bind(config, pool).await?;
    serve(bound, shutdown_signal()).await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutdown requested");
}

/// First-run administration: create the first admin account and return its one-time invite token.
pub mod bootstrap {
    use anyhow::{bail, Result};
    use harbor_proto::api::{UserRole, UserStatus};
    use sqlx::PgPool;
    use time::Duration;

    use crate::{audit, db};

    /// Create an admin in `pending_invite` state. Fails if any admin already exists,
    /// so this cannot be used to add a backdoor account to a running deployment.
    pub async fn create_first_admin(
        pool: &PgPool,
        email: &str,
        display_name: &str,
    ) -> Result<(uuid::Uuid, String)> {
        let mut tx = pool.begin().await?;
        if db::users::count_by_role(&mut *tx, UserRole::Admin).await? > 0 {
            bail!("an administrator already exists; use the dashboard or API to invite more");
        }
        let user = db::users::create(&mut *tx, email, display_name, UserRole::Admin).await?;
        debug_assert_eq!(user.status(), UserStatus::PendingInvite);
        let (token, expires) =
            db::invites::create(&mut *tx, user.id, user.id, Duration::hours(72)).await?;
        audit::record(
            &mut *tx,
            audit::Entry::system("user.bootstrap_admin")
                .target("user", user.id)
                .data(serde_json::json!({ "email": email, "invite_expires_at": expires })),
        )
        .await?;
        tx.commit().await?;
        Ok((user.id, token))
    }
}
