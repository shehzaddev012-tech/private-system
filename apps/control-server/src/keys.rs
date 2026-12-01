//! Control-plane key ring: the ticket, token and relay signing keys plus the
//! data key that seals TOTP secrets at rest. Keys are generated once and kept
//! in a [`KeyStore`]; the database only ever sees public halves.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use harbor_crypto::{
    envelope::{Purpose, Signer, VerifyingKeys},
    keystore::{FileKeyStore, KeyStore},
    random,
};
use harbor_proto::api::{ControlKey, KeyPurpose};
use zeroize::Zeroizing;

const TICKET_KEY: &str = "ticket-signing";
const TOKEN_KEY: &str = "token-signing";
const RELAY_KEY: &str = "relay-signing";
const DATA_KEY: &str = "data-key";

/// All control-plane secrets.
pub struct KeyRing {
    /// Signs session tickets.
    pub ticket: Signer,
    /// Signs access tokens.
    pub token: Signer,
    /// Signs relay tokens.
    pub relay: Signer,
    data_key: Zeroizing<[u8; 32]>,
    verify_ticket: VerifyingKeys,
    verify_token: VerifyingKeys,
    verify_relay: VerifyingKeys,
}

impl KeyRing {
    /// Load every key from `store`. With `generate`, missing keys are created.
    pub fn load(store: &dyn KeyStore, generate: bool) -> Result<Self> {
        let ticket = load_signer(store, TICKET_KEY, generate)?;
        let token = load_signer(store, TOKEN_KEY, generate)?;
        let relay = load_signer(store, RELAY_KEY, generate)?;
        let data_key = match store.load(DATA_KEY)? {
            Some(b) => {
                let arr: [u8; 32] =
                    b.as_slice().try_into().map_err(|_| anyhow::anyhow!("{DATA_KEY} must be 32 bytes"))?;
                Zeroizing::new(arr)
            }
            None if generate => {
                let k = Zeroizing::new(random::bytes::<32>());
                store.store(DATA_KEY, &*k)?;
                k
            }
            None => bail!("key `{DATA_KEY}` is missing; run `harbor-control gen-keys` or set HARBOR_AUTO_GENERATE_KEYS=true"),
        };
        let only = |s: &Signer| -> Result<VerifyingKeys> {
            let mut v = VerifyingKeys::new();
            v.insert_with_kid(s.kid(), &s.public())?;
            Ok(v)
        };
        let (verify_ticket, verify_token, verify_relay) =
            (only(&ticket)?, only(&token)?, only(&relay)?);
        Ok(Self {
            ticket,
            token,
            relay,
            data_key,
            verify_ticket,
            verify_token,
            verify_relay,
        })
    }

    /// Load from a directory of plain files (servers; the directory is a secrets volume).
    pub fn load_dir(dir: &std::path::Path, generate: bool) -> Result<Self> {
        Self::load(&FileKeyStore::new(dir), generate)
    }

    /// Verifying set for one purpose. Keys are never shared across purposes, so a
    /// document signed by the ticket key can never pass as an access token.
    pub fn verifying(&self, purpose: Purpose) -> &VerifyingKeys {
        match purpose {
            Purpose::SessionTicket | Purpose::KeySet => &self.verify_ticket,
            Purpose::AccessToken => &self.verify_token,
            Purpose::RelayToken => &self.verify_relay,
        }
    }

    /// Public keys for hosts to pin at enrolment.
    pub fn control_keys(&self) -> Vec<ControlKey> {
        vec![
            ControlKey {
                kid: self.ticket.kid().to_owned(),
                purpose: KeyPurpose::Ticket,
                public_key: self.ticket.public(),
            },
            ControlKey {
                kid: self.token.kid().to_owned(),
                purpose: KeyPurpose::Token,
                public_key: self.token.public(),
            },
            ControlKey {
                kid: self.relay.kid().to_owned(),
                purpose: KeyPurpose::Relay,
                public_key: self.relay.public(),
            },
        ]
    }

    /// Seal `plaintext` bound to `aad` with the data key. Output: 24-byte nonce || ciphertext.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new((&*self.data_key).into());
        let nonce = random::bytes::<24>();
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("seal failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Inverse of [`KeyRing::seal`].
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < 24 + 16 {
            bail!("sealed blob too short");
        }
        let (nonce, ct) = sealed.split_at(24);
        let cipher = XChaCha20Poly1305::new((&*self.data_key).into());
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| anyhow::anyhow!("open failed: wrong key or tampered data"))
    }
}

fn load_signer(store: &dyn KeyStore, name: &str, generate: bool) -> Result<Signer> {
    match store.load(name)? {
        Some(seed) => Signer::from_seed(&seed).with_context(|| format!("key `{name}` is corrupt")),
        None if generate => {
            let s = Signer::generate();
            store.store(name, &*s.seed())?;
            tracing::info!(key = name, kid = s.kid(), "generated signing key");
            Ok(s)
        }
        None => bail!("key `{name}` is missing; run `harbor-control gen-keys` or set HARBOR_AUTO_GENERATE_KEYS=true"),
    }
}

/// Shared handle.
pub type SharedKeyRing = Arc<KeyRing>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_reload_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            KeyRing::load_dir(dir.path(), false).is_err(),
            "missing keys must not be silently created"
        );
        let a = KeyRing::load_dir(dir.path(), true).unwrap();
        let b = KeyRing::load_dir(dir.path(), false).unwrap();
        assert_eq!(a.ticket.kid(), b.ticket.kid());
        assert_eq!(a.control_keys(), b.control_keys());
        assert_eq!(a.verifying(Purpose::AccessToken).len(), 1);
    }

    #[test]
    fn seal_open_roundtrip_binds_aad() {
        let dir = tempfile::tempdir().unwrap();
        let k = KeyRing::load_dir(dir.path(), true).unwrap();
        let sealed = k.seal(b"user-1", b"totp-secret").unwrap();
        assert_eq!(&**k.open(b"user-1", &sealed).unwrap(), b"totp-secret");
        assert!(k.open(b"user-2", &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered[30] ^= 1;
        assert!(k.open(b"user-1", &tampered).is_err());
        assert!(k.open(b"user-1", &sealed[..10]).is_err());
    }
}
