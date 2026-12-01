//! Access tokens: Ed25519-signed CBOR envelopes (decision D21) carried as
//! bearer tokens. Short-lived; the refresh token (database-backed, rotating)
//! is in `db::refresh_tokens`.

use harbor_crypto::envelope::{decode_compact, encode_compact, Purpose};
use harbor_proto::api::UserRole;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{error::ApiError, keys::KeyRing};

/// Claims inside an access token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessClaims {
    /// User id.
    pub sub: Uuid,
    /// Client device id the token is bound to.
    pub cdv: Uuid,
    /// Role at issue time (advisory; handlers reload the user).
    pub role: UserRole,
    /// Issued at, unix seconds.
    pub iat: i64,
    /// Expiry, unix seconds.
    pub exp: i64,
    /// Token id.
    pub jti: Uuid,
}

/// Issue a token valid for `ttl`.
pub fn issue(
    keys: &KeyRing,
    user_id: Uuid,
    client_device_id: Uuid,
    role: UserRole,
    ttl: std::time::Duration,
) -> anyhow::Result<(String, AccessClaims)> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = AccessClaims {
        sub: user_id,
        cdv: client_device_id,
        role,
        iat: now,
        exp: now + ttl.as_secs() as i64,
        jti: Uuid::now_v7(),
    };
    let env = keys.token.sign(Purpose::AccessToken, &claims)?;
    Ok((encode_compact(&env)?, claims))
}

/// Verify signature and expiry.
pub fn verify(keys: &KeyRing, token: &str) -> Result<AccessClaims, ApiError> {
    let env = decode_compact(token).map_err(|_| ApiError::unauthorized())?;
    let claims: AccessClaims = keys
        .verifying(Purpose::AccessToken)
        .verify(Purpose::AccessToken, &env)
        .map_err(|_| ApiError::unauthorized())?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if claims.exp <= now || claims.iat > now + 60 {
        return Err(ApiError::new(
            axum::http::StatusCode::UNAUTHORIZED,
            "token_expired",
            "access token expired",
        ));
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_verify_and_reject_expired() {
        let dir = tempfile::tempdir().unwrap();
        let keys = KeyRing::load_dir(dir.path(), true).unwrap();
        let (tok, claims) = issue(
            &keys,
            Uuid::nil(),
            Uuid::max(),
            UserRole::Developer,
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(verify(&keys, &tok).unwrap(), claims);
        let (expired, _) = issue(
            &keys,
            Uuid::nil(),
            Uuid::max(),
            UserRole::Developer,
            std::time::Duration::from_secs(0),
        )
        .unwrap();
        assert_eq!(verify(&keys, &expired).unwrap_err().code, "token_expired");
        assert_eq!(verify(&keys, "garbage").unwrap_err().code, "unauthorized");
        // A ticket-key signature must not be accepted as an access token.
        let env = keys.ticket.sign(Purpose::AccessToken, &claims).unwrap();
        let forged = encode_compact(&env).unwrap();
        assert_eq!(verify(&keys, &forged).unwrap_err().code, "unauthorized");
    }
}
