//! `harbor-relay`: reflexive-address service (Phase 1). The QUIC relay and
//! WebSocket tunnel listeners are added in Phases 3 and 6.

use anyhow::{Context, Result};
use harbor_relay::{config::Config, stun};
use tokio::net::UdpSocket;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_env("HARBOR_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer())
        .init();

    let config = Config::from_env()?;
    let keys = config.verifying_keys()?;
    tracing::info!(name = %config.name, token_keys = keys.len(), "relay token keys loaded");

    let socket = UdpSocket::bind(config.stun_bind)
        .await
        .with_context(|| format!("bind {}", config.stun_bind))?;
    tracing::info!(addr = %config.stun_bind, "reflexive address service listening");

    let mut buf = vec![0u8; 1500];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "udp recv failed");
                continue;
            }
        };
        if let Some(req) = stun::parse_binding_request(&buf[..n]) {
            let resp = stun::binding_response(&req, from);
            if let Err(e) = socket.send_to(&resp, from).await {
                tracing::debug!(error = %e, %from, "udp send failed");
            }
        }
    }
}
