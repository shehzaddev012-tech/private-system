//! Relay configuration from `HARBOR_RELAY_*` environment variables.

use std::net::SocketAddr;

use anyhow::{bail, Context, Result};
use harbor_crypto::envelope::VerifyingKeys;
use harbor_proto::Key32;

/// Relay settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// UDP address for the reflexive (STUN Binding) listener.
    pub stun_bind: SocketAddr,
    /// Control-plane relay-token public keys, `kid:hex` pairs.
    pub token_keys: Vec<(String, Key32)>,
    /// Relay name reported in logs and health.
    pub name: String,
}

impl Config {
    /// Read from the environment.
    pub fn from_env() -> Result<Self> {
        let stun_bind = std::env::var("HARBOR_RELAY_STUN_BIND")
            .unwrap_or_else(|_| "0.0.0.0:3478".into())
            .parse()
            .context("HARBOR_RELAY_STUN_BIND must be host:port")?;
        let raw = std::env::var("HARBOR_RELAY_TOKEN_PUBKEYS").context(
            "HARBOR_RELAY_TOKEN_PUBKEYS is required: comma-separated `kid:hex` pairs printed by `harbor-control gen-keys` (purpose `relay`)",
        )?;
        let token_keys = parse_pubkeys(&raw)?;
        Ok(Self {
            stun_bind,
            token_keys,
            name: std::env::var("HARBOR_RELAY_NAME").unwrap_or_else(|_| "relay".into()),
        })
    }

    /// Verifying set built from `token_keys`.
    pub fn verifying_keys(&self) -> Result<VerifyingKeys> {
        let mut v = VerifyingKeys::new();
        for (kid, key) in &self.token_keys {
            v.insert_with_kid(kid.clone(), key)?;
        }
        Ok(v)
    }
}

/// Parse `kid:hex,kid:hex`.
pub fn parse_pubkeys(raw: &str) -> Result<Vec<(String, Key32)>> {
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (kid, hex) = part
            .split_once(':')
            .with_context(|| format!("`{part}` is not kid:hex"))?;
        if kid.is_empty() || kid.len() > 64 {
            bail!("invalid kid `{kid}`");
        }
        out.push((
            kid.to_owned(),
            Key32::from_hex(hex).with_context(|| format!("bad public key for kid {kid}"))?,
        ));
    }
    if out.is_empty() {
        bail!("no relay token public keys configured");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pairs() {
        let hex = "ab".repeat(32);
        let v = parse_pubkeys(&format!("k1:{hex}, k2:{hex}")).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].0, "k2");
        assert!(parse_pubkeys("").is_err());
        assert!(parse_pubkeys("k1:zz").is_err());
        assert!(parse_pubkeys("nocolon").is_err());
    }
}
