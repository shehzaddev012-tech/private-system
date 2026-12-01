//! `harbor-control` command line: serve, generate keys, bootstrap the first admin, migrate.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

#[derive(Parser)]
#[command(name = "harbor-control", version, about = "Harbor control plane")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the API server (default).
    Serve,
    /// Apply pending migrations as the schema owner, grant the application role, and exit.
    Migrate {
        /// Role the server connects as. It must already exist.
        #[arg(long, env = "HARBOR_APP_DB_ROLE", default_value = "harbor_app")]
        app_role: String,
    },
    /// Generate signing keys and the data key into a directory (no-op for keys that exist).
    GenKeys {
        /// Target directory (default: HARBOR_KEYS_DIR).
        #[arg(long, env = "HARBOR_KEYS_DIR")]
        keys_dir: PathBuf,
    },
    /// Create the first administrator and print a one-time invite token.
    BootstrapAdmin {
        /// Login email.
        #[arg(long)]
        email: String,
        /// Display name.
        #[arg(long, default_value = "Administrator")]
        display_name: String,
    },
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("HARBOR_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info,sqlx=warn"));
    let json = std::env::var("HARBOR_LOG_FORMAT")
        .map(|v| v == "json")
        .unwrap_or(false);
    let registry = tracing_subscriber::registry().with(filter);
    if json {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer()).init();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve => {
            let config = harbor_control::Config::from_env()?;
            harbor_control::run(config).await
        }
        Cmd::Migrate { app_role } => {
            let url = std::env::var("HARBOR_MIGRATION_DATABASE_URL")
                .context("HARBOR_MIGRATION_DATABASE_URL (schema owner) is required")?;
            harbor_control::migrate(&url, &app_role).await?;
            println!("migrations applied");
            Ok(())
        }
        Cmd::GenKeys { keys_dir } => {
            let ring = harbor_control::keys::KeyRing::load_dir(&keys_dir, true)?;
            for k in ring.control_keys() {
                println!("{:<7} kid={} public={}", k.purpose, k.kid, k.public_key);
            }
            println!("keys are in {}", keys_dir.display());
            Ok(())
        }
        Cmd::BootstrapAdmin {
            email,
            display_name,
        } => {
            let url =
                std::env::var("HARBOR_DATABASE_URL").context("HARBOR_DATABASE_URL is required")?;
            let pool = harbor_control::connect(&url, 2).await?;
            harbor_control::db::privileges::verify_runtime(&pool, &harbor_control::MIGRATOR)
                .await?;
            let (id, token) =
                harbor_control::bootstrap::create_first_admin(&pool, &email, &display_name).await?;
            println!("administrator created: {id}");
            println!("one-time invite token (valid 72 h, shown once):");
            println!("{token}");
            println!("accept it with POST /v1/auth/accept-invite {{\"invite_token\": ..., \"password\": ...}}");
            Ok(())
        }
    }
}
