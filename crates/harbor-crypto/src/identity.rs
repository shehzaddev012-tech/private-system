//! Identity keypairs for hosts and client devices.
//!
//! An identity is an Ed25519 signing key plus an X25519 agreement key,
//! generated together. Both public halves are registered with the control
//! plane and named in session tickets, so peers verify the Noise static key
//! directly against the ticket without any key conversion.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use harbor_proto::{Key32, PublicKeys};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{random, Error, Result};

/// A complete identity: both private keys.
pub struct Identity {
    signing: SigningKey,
    agreement: StaticSecret,
}

impl Identity {
    /// Serialised secret length: 32 bytes Ed25519 seed + 32 bytes X25519 scalar.
    pub const SECRET_LEN: usize = 64;

    /// Generate a fresh identity from OS randomness.
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random::bytes::<32>());
        let scalar = Zeroizing::new(random::bytes::<32>());
        Self {
            signing: SigningKey::from_bytes(&seed),
            agreement: StaticSecret::from(*scalar),
        }
    }

    /// Public halves.
    pub fn public(&self) -> PublicKeys {
        PublicKeys {
            signing: Key32(self.signing.verifying_key().to_bytes()),
            agreement: Key32(XPublicKey::from(&self.agreement).to_bytes()),
        }
    }

    /// Fingerprint of the public keys.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public())
    }

    /// Sign `msg` with the Ed25519 key.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// The X25519 private scalar, for the Noise handshake.
    pub fn agreement_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.agreement.to_bytes())
    }

    /// Serialise both private keys for sealed storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.signing.to_bytes());
        out[32..].copy_from_slice(&self.agreement.to_bytes());
        out
    }

    /// Restore from [`Identity::to_secret_bytes`].
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::SECRET_LEN {
            return Err(Error::MalformedKey("identity secret must be 64 bytes"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&bytes[32..]);
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
            agreement: StaticSecret::from(*x),
        })
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.fingerprint())
    }
}

/// Verify an Ed25519 signature made by `signing` over `msg`.
pub fn verify(signing: &Key32, msg: &[u8], sig: &[u8]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(signing.as_bytes())
        .map_err(|_| Error::MalformedKey("ed25519 public key"))?;
    let sig = Signature::from_slice(sig).map_err(|_| Error::BadSignature)?;
    vk.verify_strict(msg, &sig).map_err(|_| Error::BadSignature)
}

/// Human-readable fingerprint: first 20 bytes of SHA-256(signing || agreement),
/// base32, grouped in fours: `ABCD-EFGH-…` (8 groups).
pub fn fingerprint(keys: &PublicKeys) -> String {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(keys.signing.as_bytes());
    buf[32..].copy_from_slice(keys.agreement.as_bytes());
    let digest = random::sha256(&buf);
    let b32 = data_encoding::BASE32_NOPAD.encode(&digest[..20]);
    b32.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_secret_bytes() {
        let id = Identity::generate();
        let back = Identity::from_secret_bytes(&*id.to_secret_bytes()).unwrap();
        assert_eq!(id.public(), back.public());
        assert!(Identity::from_secret_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate();
        let sig = id.sign(b"hello");
        verify(&id.public().signing, b"hello", &sig).unwrap();
        assert!(verify(&id.public().signing, b"hellp", &sig).is_err());
        let other = Identity::generate();
        assert!(verify(&other.public().signing, b"hello", &sig).is_err());
    }

    #[test]
    fn fingerprint_shape() {
        let fp = Identity::generate().fingerprint();
        assert_eq!(fp.len(), 32 + 7, "{fp}");
        assert_eq!(fp.split('-').count(), 8);
    }

    #[test]
    fn agreement_public_matches_secret() {
        let id = Identity::generate();
        let pk = XPublicKey::from(&StaticSecret::from(*id.agreement_secret()));
        assert_eq!(pk.to_bytes(), *id.public().agreement.as_bytes());
    }
}
