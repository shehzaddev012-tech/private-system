//! Shared application state.

use std::{
    ops::Deref,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use sqlx::PgPool;

use crate::{
    auth::password::Passwords,
    config::Config,
    keys::KeyRing,
    store::{MemoryStore, Store},
    ws::device::{PendingSessions, Registry},
};

/// How long a request waits for a hashing slot before answering 503.
const HASH_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Cheaply cloneable handle to everything handlers need.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

/// State contents.
pub struct Inner {
    /// Configuration.
    pub config: Config,
    /// Database pool.
    pub db: PgPool,
    /// Signing and data keys.
    pub keys: KeyRing,
    /// Password hashing off the async runtime.
    pub passwords: Passwords,
    /// Ephemeral store.
    pub store: Arc<dyn Store>,
    /// Connected devices.
    pub devices: Registry,
    /// Callers waiting on a host's answer to a session request.
    pub pending_sessions: PendingSessions,
    /// Process start, for uptime.
    pub started_at: Instant,
}

impl AppState {
    /// Load keys and build state.
    pub async fn new(config: Config, db: PgPool) -> Result<Self> {
        config.validate()?;
        let keys = KeyRing::load_dir(&config.keys_dir, config.auto_generate_keys)
            .with_context(|| format!("load keys from {}", config.keys_dir.display()))?;
        let passwords =
            Passwords::new(config.password_hash_concurrency, HASH_QUEUE_TIMEOUT).await?;
        Ok(Self(Arc::new(Inner {
            config,
            db,
            keys,
            passwords,
            store: Arc::new(MemoryStore::new()),
            devices: Registry::default(),
            pending_sessions: PendingSessions::default(),
            started_at: Instant::now(),
        })))
    }
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}
