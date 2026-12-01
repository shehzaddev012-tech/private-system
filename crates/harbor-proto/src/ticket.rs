//! Session tickets and relay tokens: signed documents issued by the control
//! plane and verified by peers and relays. Serialised as CBOR inside a
//! [`SignedEnvelope`]; the signing primitives live in `harbor-crypto`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{bytes::b64bytes, ConcurrencyPolicy, Features, Key32};

/// The two public keys that make up an identity (host, client device).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublicKeys {
    /// Ed25519 verifying key.
    pub signing: Key32,
    /// X25519 public key used as the Noise static key.
    pub agreement: Key32,
}

/// Role of a participant in a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ParticipantRole {
    /// May send input (subject to feature bits and arbitration).
    Controller,
    /// View only.
    Viewer,
}

/// Where a peer may find a relay for this session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayHint {
    /// Relay hostname or IP.
    pub host: String,
    /// QUIC port.
    pub port: u16,
    /// SHA-256 fingerprint of the relay's TLS certificate, hex.
    pub cert_fingerprint: String,
}

/// Authorisation for one participant to join one session on one device.
///
/// Both peers verify: the envelope signature, `expires_at`, that their own
/// identity appears in the correct slot, and after the Noise handshake that
/// the remote static key equals the key named here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTicket {
    /// Ticket format version.
    pub v: u8,
    /// Session this ticket belongs to.
    pub session_id: Uuid,
    /// Host device.
    pub device_id: Uuid,
    /// Host identity keys.
    pub host_keys: PublicKeys,
    /// Developer.
    pub user_id: Uuid,
    /// Developer's client machine.
    pub client_device_id: Uuid,
    /// Client identity keys.
    pub client_keys: PublicKeys,
    /// Participant record id.
    pub participant_id: Uuid,
    /// Role.
    pub role: ParticipantRole,
    /// Effective features for this participant.
    pub features: Features,
    /// Device concurrency policy at issue time.
    pub concurrency: ConcurrencyPolicy,
    /// Unix seconds.
    pub issued_at: i64,
    /// Unix seconds.
    pub expires_at: i64,
    /// Relays the peers may use.
    pub relay_hints: Vec<RelayHint>,
}

impl SessionTicket {
    /// Current format version.
    pub const VERSION: u8 = 1;

    /// Whether the ticket is within its validity window at `now` (unix seconds).
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.v == Self::VERSION && self.issued_at <= now && now < self.expires_at
    }
}

/// Which side of a relayed session a token authorises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Leg {
    /// The developer client.
    A,
    /// The host.
    B,
}

/// Authorisation to connect one leg of a session to a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayToken {
    /// Token format version.
    pub v: u8,
    /// Session to pair on.
    pub session_id: Uuid,
    /// Which leg.
    pub leg: Leg,
    /// Unix seconds; relays reject tokens past this.
    pub expires_at: i64,
    /// Random nonce so two tokens for the same leg differ.
    pub nonce: Key32,
}

impl RelayToken {
    /// Current format version.
    pub const VERSION: u8 = 1;

    /// Whether the token may still be used to connect at `now`.
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.v == Self::VERSION && now < self.expires_at
    }
}

/// A signed CBOR payload. `kid` names the control-plane key that signed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    /// Key id.
    pub kid: String,
    /// CBOR-encoded payload.
    #[serde(with = "b64bytes")]
    pub payload: Vec<u8>,
    /// Ed25519 signature over the domain-separated payload.
    #[serde(with = "b64bytes")]
    pub sig: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_validity_window() {
        let t = SessionTicket {
            v: 1,
            session_id: Uuid::nil(),
            device_id: Uuid::nil(),
            host_keys: PublicKeys {
                signing: Key32([1; 32]),
                agreement: Key32([2; 32]),
            },
            user_id: Uuid::nil(),
            client_device_id: Uuid::nil(),
            client_keys: PublicKeys {
                signing: Key32([3; 32]),
                agreement: Key32([4; 32]),
            },
            participant_id: Uuid::nil(),
            role: ParticipantRole::Controller,
            features: Features::VIEW | Features::CONTROL,
            concurrency: ConcurrencyPolicy::SingleController,
            issued_at: 100,
            expires_at: 200,
            relay_hints: vec![],
        };
        assert!(!t.is_valid_at(99));
        assert!(t.is_valid_at(100));
        assert!(t.is_valid_at(199));
        assert!(!t.is_valid_at(200));
        let mut buf = Vec::new();
        ciborium::into_writer(&t, &mut buf).unwrap();
        let back: SessionTicket = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn envelope_json_uses_base64url() {
        let e = SignedEnvelope {
            kid: "k1".into(),
            payload: vec![1, 2, 3],
            sig: vec![0xff; 4],
        };
        let j = serde_json::to_value(&e).unwrap();
        assert_eq!(j["payload"], "AQID");
        let back: SignedEnvelope = serde_json::from_value(j).unwrap();
        assert_eq!(back, e);
    }
}
