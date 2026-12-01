//! Device WebSocket channel between a host and the control plane.
//!
//! Session-related messages (offer/accept, signalling, kill) are added in
//! Phase 2; this module currently covers authentication, hello, heartbeat,
//! policy distribution and revocation.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{bytes::b64bytes, DevicePolicy, Key32};

/// Domain separation prefix for device challenge signatures.
pub const DEVICE_AUTH_DOMAIN: &[u8] = b"harbor-device-auth-v1\0";

/// Bytes a device signs to answer a [`DeviceServerMessage::Challenge`].
///
/// Layout: `DOMAIN || len(server_name) as u16 BE || server_name || timestamp as i64 BE || nonce`.
pub fn device_challenge_message(nonce: &Key32, server_name: &str, timestamp: i64) -> Vec<u8> {
    let name = server_name.as_bytes();
    let mut out = Vec::with_capacity(DEVICE_AUTH_DOMAIN.len() + 2 + name.len() + 8 + 32);
    out.extend_from_slice(DEVICE_AUTH_DOMAIN);
    out.extend_from_slice(&(name.len().min(u16::MAX as usize) as u16).to_be_bytes());
    out.extend_from_slice(&name[..name.len().min(u16::MAX as usize)]);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(nonce.as_bytes());
    out
}

/// Control plane → host.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceServerMessage {
    /// First message after connect. The host must answer with `auth`.
    Challenge {
        /// Random per-connection nonce.
        nonce: Key32,
        /// The control plane's public hostname; bound into the signature.
        server_name: String,
        /// Server unix time, seconds.
        timestamp: i64,
    },
    /// Authentication accepted.
    AuthOk {
        /// The authenticated device.
        device_id: Uuid,
        /// Current policy for the device.
        policy: DevicePolicy,
        /// Server unix time, seconds.
        server_time: i64,
        /// How often the host must send `heartbeat`.
        heartbeat_interval_s: u32,
    },
    /// Policy changed; applies immediately.
    PolicyUpdate {
        /// New policy.
        policy: DevicePolicy,
    },
    /// The device has been revoked. The host must wipe its credentials and stop.
    Revoked {
        /// Human-readable reason.
        reason: String,
    },
    /// Protocol or authorisation error; the server closes after sending it.
    Error {
        /// Stable error code.
        code: String,
        /// Human-readable message.
        message: String,
    },
}

/// Host → control plane.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceClientMessage {
    /// Answer to the challenge.
    Auth {
        /// Claimed device id.
        device_id: Uuid,
        /// Device unix time used in the signed message; must be close to server time.
        timestamp: i64,
        /// Ed25519 signature over [`device_challenge_message`].
        #[serde(with = "b64bytes")]
        signature: Vec<u8>,
    },
    /// Sent once after `auth_ok`.
    Hello {
        /// Agent semantic version.
        agent_version: String,
        /// Windows build string.
        os_build: String,
        /// Hardware summary (CPU, GPU, monitors, encoders found).
        hw_info: Value,
        /// Optional capability strings, e.g. `video.h264`.
        capabilities: Vec<String>,
        /// Peer protocol version the agent speaks.
        protocol_version: u32,
    },
    /// Periodic liveness signal with session statistics.
    Heartbeat {
        /// Number of active sessions on the host.
        active_sessions: u32,
        /// Free-form statistics.
        stats: Value,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_message_layout() {
        let m = device_challenge_message(&Key32([0xAA; 32]), "harbor.example", 1_700_000_000);
        assert!(m.starts_with(DEVICE_AUTH_DOMAIN));
        let i = DEVICE_AUTH_DOMAIN.len();
        assert_eq!(&m[i..i + 2], &(14u16).to_be_bytes());
        assert_eq!(&m[i + 2..i + 16], b"harbor.example");
        assert_eq!(&m[i + 16..i + 24], &1_700_000_000i64.to_be_bytes());
        assert_eq!(&m[i + 24..], &[0xAA; 32]);
    }

    #[test]
    fn messages_are_tagged_json() {
        let m = DeviceClientMessage::Auth {
            device_id: Uuid::nil(),
            timestamp: 5,
            signature: vec![1, 2],
        };
        let j = serde_json::to_value(&m).unwrap();
        assert_eq!(j["type"], "auth");
        assert_eq!(j["signature"], "AQI");
        let back: DeviceClientMessage = serde_json::from_value(j).unwrap();
        assert_eq!(back, m);
    }
}
