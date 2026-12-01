//! Runtime configuration. Every value comes from the environment (prefix
//! `HARBOR_`) or is constructed directly by tests. No secrets live here: keys
//! are loaded from `keys_dir` by [`crate::keys`].

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::{bail, Context, Result};

/// Control-plane configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Listen address.
    pub bind: SocketAddr,
    /// PostgreSQL URL.
    pub database_url: String,
    /// Pool size.
    pub db_max_connections: u32,
    /// Directory holding the signing keys and data key.
    pub keys_dir: PathBuf,
    /// Generate keys on first start if the directory is empty.
    pub auto_generate_keys: bool,
    /// Externally visible base URL, e.g. `https://harbor.example.com`. Used for the
    /// device WebSocket URL and as the server name bound into device challenges.
    pub public_url: String,
    /// Trust `X-Forwarded-For` from the reverse proxy.
    pub trust_proxy: bool,
    /// Access token lifetime.
    pub access_token_ttl: Duration,
    /// Refresh token lifetime.
    pub refresh_token_ttl: Duration,
    /// Lifetime of the intermediate login token.
    pub login_token_ttl: Duration,
    /// Every password-step response takes at least this long, hiding which branch ran.
    pub login_response_floor: Duration,
    /// Password hashes allowed to run at once (64 MiB each).
    pub password_hash_concurrency: usize,
    /// Developers must enrol TOTP (admins always must).
    pub require_totp_for_developers: bool,
    /// Device heartbeat interval announced to hosts.
    pub heartbeat_interval: Duration,
    /// Time without a heartbeat after which a device is offline.
    pub heartbeat_ttl: Duration,
    /// Default and maximum enrolment token lifetimes.
    pub enrollment_token_default_ttl: Duration,
    /// Upper bound for enrolment token lifetime.
    pub enrollment_token_max_ttl: Duration,
    /// Allowed clock skew for signed timestamps (device auth, client signatures).
    pub max_clock_skew: Duration,
    /// Allowed browser origins for CORS (dashboard). Empty = same-origin only.
    pub cors_origins: Vec<String>,
}

impl Config {
    /// Read from `HARBOR_*` environment variables.
    pub fn from_env() -> Result<Self> {
        fn var(name: &str) -> Result<String> {
            std::env::var(name).with_context(|| format!("{name} is required"))
        }
        fn var_or(name: &str, default: &str) -> String {
            std::env::var(name).unwrap_or_else(|_| default.to_owned())
        }
        fn secs(name: &str, default: u64) -> Result<Duration> {
            let v = var_or(name, &default.to_string());
            Ok(Duration::from_secs(v.parse::<u64>().with_context(
                || format!("{name} must be an integer number of seconds"),
            )?))
        }
        fn flag(name: &str, default: bool) -> Result<bool> {
            match var_or(name, if default { "true" } else { "false" })
                .to_ascii_lowercase()
                .as_str()
            {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" => Ok(false),
                other => bail!("{name} must be a boolean, got `{other}`"),
            }
        }

        let cfg = Self {
            bind: var_or("HARBOR_BIND", "127.0.0.1:8080")
                .parse()
                .context("HARBOR_BIND must be host:port")?,
            database_url: var("HARBOR_DATABASE_URL")?,
            db_max_connections: var_or("HARBOR_DB_MAX_CONNECTIONS", "10")
                .parse()
                .context("HARBOR_DB_MAX_CONNECTIONS")?,
            keys_dir: PathBuf::from(var("HARBOR_KEYS_DIR")?),
            auto_generate_keys: flag("HARBOR_AUTO_GENERATE_KEYS", false)?,
            public_url: var("HARBOR_PUBLIC_URL")?,
            trust_proxy: flag("HARBOR_TRUST_PROXY", false)?,
            access_token_ttl: secs("HARBOR_ACCESS_TOKEN_TTL_SECS", 900)?,
            refresh_token_ttl: secs("HARBOR_REFRESH_TOKEN_TTL_SECS", 30 * 24 * 3600)?,
            login_token_ttl: secs("HARBOR_LOGIN_TOKEN_TTL_SECS", 300)?,
            login_response_floor: Duration::from_millis(
                var_or("HARBOR_LOGIN_RESPONSE_FLOOR_MS", "750")
                    .parse()
                    .context("HARBOR_LOGIN_RESPONSE_FLOOR_MS must be milliseconds")?,
            ),
            password_hash_concurrency: var_or(
                "HARBOR_PASSWORD_HASH_CONCURRENCY",
                &default_hash_concurrency().to_string(),
            )
            .parse()
            .context("HARBOR_PASSWORD_HASH_CONCURRENCY must be a positive integer")?,
            require_totp_for_developers: flag("HARBOR_REQUIRE_TOTP_FOR_DEVELOPERS", true)?,
            heartbeat_interval: secs("HARBOR_HEARTBEAT_INTERVAL_SECS", 30)?,
            heartbeat_ttl: secs("HARBOR_HEARTBEAT_TTL_SECS", 90)?,
            enrollment_token_default_ttl: secs("HARBOR_ENROLLMENT_TOKEN_TTL_SECS", 86_400)?,
            enrollment_token_max_ttl: secs("HARBOR_ENROLLMENT_TOKEN_MAX_TTL_SECS", 7 * 86_400)?,
            max_clock_skew: secs("HARBOR_MAX_CLOCK_SKEW_SECS", 300)?,
            cors_origins: var_or("HARBOR_CORS_ORIGINS", "")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Sanity checks shared by `from_env` and tests.
    pub fn validate(&self) -> Result<()> {
        if !(self.public_url.starts_with("https://") || self.public_url.starts_with("http://")) {
            bail!("HARBOR_PUBLIC_URL must start with http:// or https://");
        }
        if self.public_url.ends_with('/') {
            bail!("HARBOR_PUBLIC_URL must not end with a slash");
        }
        if self.login_response_floor < Duration::from_millis(250)
            || self.login_response_floor > Duration::from_secs(10)
        {
            bail!("login response floor must be between 250 ms and 10 s");
        }
        if !(1..=64).contains(&self.password_hash_concurrency) {
            bail!("password hash concurrency must be between 1 and 64");
        }
        if self.heartbeat_ttl <= self.heartbeat_interval {
            bail!("heartbeat TTL must exceed the heartbeat interval");
        }
        if self.access_token_ttl < Duration::from_secs(60)
            || self.access_token_ttl > Duration::from_secs(3600)
        {
            bail!("access token TTL must be between 60 and 3600 seconds");
        }
        if self.enrollment_token_default_ttl > self.enrollment_token_max_ttl {
            bail!("enrollment token default TTL exceeds the maximum");
        }
        Ok(())
    }

    /// Hostname component of `public_url`, bound into device challenges.
    pub fn server_name(&self) -> &str {
        let no_scheme = self
            .public_url
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&self.public_url);
        no_scheme.split('/').next().unwrap_or(no_scheme)
    }

    /// WebSocket URL for the device channel.
    pub fn device_ws_url(&self) -> String {
        let ws = if self.public_url.starts_with("https://") {
            self.public_url.replacen("https://", "wss://", 1)
        } else {
            self.public_url.replacen("http://", "ws://", 1)
        };
        format!("{ws}{}/ws/device", harbor_proto::API_PREFIX)
    }

    /// Configuration suitable for tests: ephemeral port, short TTLs where safe.
    pub fn for_tests(database_url: String, keys_dir: PathBuf) -> Self {
        Self {
            bind: "127.0.0.1:0".parse().expect("valid"),
            database_url,
            db_max_connections: 5,
            keys_dir,
            auto_generate_keys: true,
            public_url: "http://harbor.test".into(),
            trust_proxy: false,
            access_token_ttl: Duration::from_secs(900),
            refresh_token_ttl: Duration::from_secs(3600),
            login_token_ttl: Duration::from_secs(300),
            login_response_floor: Duration::from_millis(1500),
            password_hash_concurrency: 4,
            require_totp_for_developers: true,
            heartbeat_interval: Duration::from_secs(1),
            heartbeat_ttl: Duration::from_secs(3),
            enrollment_token_default_ttl: Duration::from_secs(3600),
            enrollment_token_max_ttl: Duration::from_secs(7 * 86_400),
            max_clock_skew: Duration::from_secs(300),
            cors_origins: vec![],
        }
    }
}

fn default_hash_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_and_ws_url() {
        let mut c = Config::for_tests("postgres://x".into(), PathBuf::from("."));
        c.public_url = "https://harbor.example.com".into();
        assert_eq!(c.server_name(), "harbor.example.com");
        assert_eq!(c.device_ws_url(), "wss://harbor.example.com/v1/ws/device");
        c.public_url = "http://localhost:8080".into();
        assert_eq!(c.server_name(), "localhost:8080");
        assert_eq!(c.device_ws_url(), "ws://localhost:8080/v1/ws/device");
    }

    #[test]
    fn validate_rejects_bad_values() {
        let mut c = Config::for_tests("postgres://x".into(), PathBuf::from("."));
        c.validate().unwrap();
        c.public_url = "harbor.example.com".into();
        assert!(c.validate().is_err());
        c.public_url = "https://h/".into();
        assert!(c.validate().is_err());
        c.public_url = "https://h".into();
        c.heartbeat_ttl = c.heartbeat_interval;
        assert!(c.validate().is_err());
    }
}
