//! Relay token verification.

use harbor_crypto::envelope::{Purpose, VerifyingKeys};
use harbor_proto::{RelayToken, SignedEnvelope};

/// Why a token was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    /// Bad signature, unknown kid or malformed payload.
    #[error("token not verifiable")]
    Invalid,
    /// Past `expires_at` or wrong version.
    #[error("token expired or unsupported version")]
    Expired,
}

/// Verify `env` and check validity at `now` (unix seconds).
pub fn verify(
    keys: &VerifyingKeys,
    env: &SignedEnvelope,
    now: i64,
) -> Result<RelayToken, TokenError> {
    let token: RelayToken = keys
        .verify(Purpose::RelayToken, env)
        .map_err(|_| TokenError::Invalid)?;
    if !token.is_valid_at(now) {
        return Err(TokenError::Expired);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use harbor_crypto::envelope::Signer;
    use harbor_proto::{Key32, Leg};
    use uuid::Uuid;

    use super::*;

    fn token(exp: i64) -> RelayToken {
        RelayToken {
            v: RelayToken::VERSION,
            session_id: Uuid::now_v7(),
            leg: Leg::A,
            expires_at: exp,
            nonce: Key32([1; 32]),
        }
    }

    #[test]
    fn accepts_valid_and_rejects_expired_tampered_wrong_purpose() {
        let signer = Signer::generate();
        let mut keys = VerifyingKeys::new();
        keys.insert_with_kid(signer.kid(), &signer.public())
            .unwrap();
        let ok = signer.sign(Purpose::RelayToken, &token(1_000)).unwrap();
        assert_eq!(verify(&keys, &ok, 999).unwrap().leg, Leg::A);
        assert_eq!(verify(&keys, &ok, 1_000), Err(TokenError::Expired));
        let mut tampered = ok.clone();
        tampered.payload[1] ^= 1;
        assert_eq!(verify(&keys, &tampered, 1), Err(TokenError::Invalid));
        let ticket_signed = signer.sign(Purpose::SessionTicket, &token(1_000)).unwrap();
        assert_eq!(verify(&keys, &ticket_signed, 1), Err(TokenError::Invalid));
        let other = Signer::generate()
            .sign(Purpose::RelayToken, &token(1_000))
            .unwrap();
        assert_eq!(verify(&keys, &other, 1), Err(TokenError::Invalid));
    }
}
