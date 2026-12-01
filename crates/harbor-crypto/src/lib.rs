//! Cryptographic building blocks shared by every Harbor binary.
//!
//! * [`identity`] — Ed25519 + X25519 identity keypairs and fingerprints.
//! * [`envelope`] — signing and verifying CBOR payloads with key ids and domain separation.
//! * [`noise`] — Noise `XX` handshake and transport wrapper (end-to-end session layer).
//! * [`keystore`] — sealed storage for secret key material (file with restricted permissions;
//!   DPAPI on Windows endpoints).
//! * [`random`] — OS randomness and hashing helpers.
//!
//! Nothing in this crate reads configuration or performs I/O other than the key store.

#![deny(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

pub mod envelope;
pub mod identity;
pub mod keystore;
pub mod noise;
pub mod random;

pub use envelope::{Purpose, Signer, VerifyingKeys};
pub use identity::{fingerprint, Identity};
pub use keystore::KeyStore;

/// Errors from this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Signature did not verify.
    #[error("invalid signature")]
    BadSignature,
    /// Key id not in the verifying set.
    #[error("unknown key id `{0}`")]
    UnknownKid(String),
    /// Key material had the wrong length or encoding.
    #[error("malformed key material: {0}")]
    MalformedKey(&'static str),
    /// CBOR encoding/decoding failed.
    #[error("encoding error: {0}")]
    Encoding(String),
    /// Noise protocol error.
    #[error("noise error: {0}")]
    Noise(#[from] snow::Error),
    /// Handshake not complete or remote static key missing.
    #[error("handshake not finished")]
    HandshakeIncomplete,
    /// Plaintext exceeds the Noise message limit.
    #[error("message too large for a single Noise message")]
    TooLarge,
    /// Key store I/O.
    #[error("key store: {0}")]
    KeyStore(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, Error>;
