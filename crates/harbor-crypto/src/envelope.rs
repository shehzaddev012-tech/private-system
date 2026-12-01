//! Signed CBOR envelopes with key ids and domain separation.
//!
//! The control plane signs session tickets, relay tokens and access tokens
//! with Ed25519. Every signature covers `purpose-tag || 0x00 || payload`, so a
//! document signed for one purpose can never be replayed as another.

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use harbor_proto::{Key32, SignedEnvelope};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

use crate::{random, Error, Result};

/// What a signature authorises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A `SessionTicket`.
    SessionTicket,
    /// A `RelayToken`.
    RelayToken,
    /// A control-plane access token.
    AccessToken,
    /// The set of control-plane public keys (rotation).
    KeySet,
}

impl Purpose {
    fn tag(self) -> &'static [u8] {
        match self {
            Purpose::SessionTicket => b"harbor/ticket/v1",
            Purpose::RelayToken => b"harbor/relay-token/v1",
            Purpose::AccessToken => b"harbor/access-token/v1",
            Purpose::KeySet => b"harbor/keyset/v1",
        }
    }
}

fn domain_message(purpose: Purpose, payload: &[u8]) -> Vec<u8> {
    let tag = purpose.tag();
    let mut m = Vec::with_capacity(tag.len() + 1 + payload.len());
    m.extend_from_slice(tag);
    m.push(0);
    m.extend_from_slice(payload);
    m
}

/// Key id for a verifying key: first 16 hex characters of SHA-256(public key).
pub fn kid_for(public: &Key32) -> String {
    data_encoding::HEXLOWER.encode(&random::sha256(public.as_bytes()))[..16].to_owned()
}

/// A signing key with its id.
pub struct Signer {
    kid: String,
    key: SigningKey,
}

impl Signer {
    /// Generate a new key; the kid is derived from the public key.
    pub fn generate() -> Self {
        let key = SigningKey::from_bytes(&Zeroizing::new(crate::random::bytes::<32>()));
        let kid = kid_for(&Key32(key.verifying_key().to_bytes()));
        Self { kid, key }
    }

    /// Restore from a 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::MalformedKey("ed25519 seed must be 32 bytes"))?;
        let key = SigningKey::from_bytes(&seed);
        let kid = kid_for(&Key32(key.verifying_key().to_bytes()));
        Ok(Self { kid, key })
    }

    /// The 32-byte seed, for sealed storage.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    /// Key id.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Public key.
    pub fn public(&self) -> Key32 {
        Key32(self.key.verifying_key().to_bytes())
    }

    /// Serialise `value` as CBOR and sign it for `purpose`.
    pub fn sign<T: Serialize>(&self, purpose: Purpose, value: &T) -> Result<SignedEnvelope> {
        let mut payload = Vec::new();
        ciborium::into_writer(value, &mut payload).map_err(|e| Error::Encoding(e.to_string()))?;
        let sig = self.key.sign(&domain_message(purpose, &payload));
        Ok(SignedEnvelope {
            kid: self.kid.clone(),
            payload,
            sig: sig.to_bytes().to_vec(),
        })
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer(kid={})", self.kid)
    }
}

/// A set of trusted verifying keys indexed by kid.
#[derive(Clone, Debug, Default)]
pub struct VerifyingKeys {
    keys: HashMap<String, VerifyingKey>,
}

impl VerifyingKeys {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust `public` under its derived kid.
    pub fn insert(&mut self, public: &Key32) -> Result<()> {
        let vk = VerifyingKey::from_bytes(public.as_bytes())
            .map_err(|_| Error::MalformedKey("ed25519 public key"))?;
        self.keys.insert(kid_for(public), vk);
        Ok(())
    }

    /// Trust `public` under an explicit kid (for keys registered with a stored kid).
    pub fn insert_with_kid(&mut self, kid: impl Into<String>, public: &Key32) -> Result<()> {
        let vk = VerifyingKey::from_bytes(public.as_bytes())
            .map_err(|_| Error::MalformedKey("ed25519 public key"))?;
        self.keys.insert(kid.into(), vk);
        Ok(())
    }

    /// Number of trusted keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no keys are trusted.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verify the envelope for `purpose` and decode its payload.
    pub fn verify<T: DeserializeOwned>(&self, purpose: Purpose, env: &SignedEnvelope) -> Result<T> {
        let vk = self
            .keys
            .get(&env.kid)
            .ok_or_else(|| Error::UnknownKid(env.kid.clone()))?;
        let sig = Signature::from_slice(&env.sig).map_err(|_| Error::BadSignature)?;
        vk.verify_strict(&domain_message(purpose, &env.payload), &sig)
            .map_err(|_| Error::BadSignature)?;
        ciborium::from_reader(env.payload.as_slice()).map_err(|e| Error::Encoding(e.to_string()))
    }
}

/// Compact string form of an envelope (CBOR, base64url without padding), for bearer tokens.
pub fn encode_compact(env: &SignedEnvelope) -> Result<String> {
    let mut buf = Vec::new();
    ciborium::into_writer(env, &mut buf).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok(data_encoding::BASE64URL_NOPAD.encode(&buf))
}

/// Inverse of [`encode_compact`].
pub fn decode_compact(s: &str) -> Result<SignedEnvelope> {
    let buf = data_encoding::BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|e| Error::Encoding(e.to_string()))?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| Error::Encoding(e.to_string()))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Doc {
        n: u32,
        s: String,
    }

    #[test]
    fn sign_verify_roundtrip() {
        let signer = Signer::generate();
        let mut keys = VerifyingKeys::new();
        keys.insert(&signer.public()).unwrap();
        let env = signer
            .sign(
                Purpose::SessionTicket,
                &Doc {
                    n: 1,
                    s: "x".into(),
                },
            )
            .unwrap();
        assert_eq!(env.kid, signer.kid());
        let back: Doc = keys.verify(Purpose::SessionTicket, &env).unwrap();
        assert_eq!(
            back,
            Doc {
                n: 1,
                s: "x".into()
            }
        );
    }

    #[test]
    fn purpose_is_domain_separated() {
        let signer = Signer::generate();
        let mut keys = VerifyingKeys::new();
        keys.insert(&signer.public()).unwrap();
        let env = signer
            .sign(
                Purpose::RelayToken,
                &Doc {
                    n: 1,
                    s: "x".into(),
                },
            )
            .unwrap();
        assert!(matches!(
            keys.verify::<Doc>(Purpose::SessionTicket, &env),
            Err(Error::BadSignature)
        ));
    }

    #[test]
    fn tampering_and_unknown_keys_fail() {
        let signer = Signer::generate();
        let mut keys = VerifyingKeys::new();
        keys.insert(&signer.public()).unwrap();
        let mut env = signer
            .sign(
                Purpose::AccessToken,
                &Doc {
                    n: 1,
                    s: "x".into(),
                },
            )
            .unwrap();
        env.payload[0] ^= 1;
        assert!(matches!(
            keys.verify::<Doc>(Purpose::AccessToken, &env),
            Err(Error::BadSignature)
        ));
        let other = Signer::generate()
            .sign(
                Purpose::AccessToken,
                &Doc {
                    n: 1,
                    s: "x".into(),
                },
            )
            .unwrap();
        assert!(matches!(
            keys.verify::<Doc>(Purpose::AccessToken, &other),
            Err(Error::UnknownKid(_))
        ));
    }

    #[test]
    fn compact_encoding_roundtrip() {
        let signer = Signer::generate();
        let env = signer
            .sign(
                Purpose::AccessToken,
                &Doc {
                    n: 7,
                    s: "y".into(),
                },
            )
            .unwrap();
        let s = encode_compact(&env).unwrap();
        assert!(!s.contains('='));
        assert_eq!(decode_compact(&s).unwrap(), env);
        assert!(decode_compact("not base64!").is_err());
    }

    #[test]
    fn seed_roundtrip_keeps_kid() {
        let a = Signer::generate();
        let b = Signer::from_seed(&*a.seed()).unwrap();
        assert_eq!(a.kid(), b.kid());
        assert_eq!(a.public(), b.public());
    }
}
