//! RFC 6238 TOTP (SHA-1, 6 digits, 30 s) with ±1 step tolerance.

use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Secret, TOTP};

/// Issuer shown in authenticator apps.
pub const ISSUER: &str = "Sky Bridge";
/// Step length.
pub const STEP_SECS: u64 = 30;

/// Twenty random bytes (160 bits), the RFC 4226 recommendation.
pub fn generate_secret() -> Vec<u8> {
    harbor_crypto::random::bytes::<20>().to_vec()
}

fn totp(secret: &[u8], account: &str) -> TOTP {
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        STEP_SECS,
        secret.to_vec(),
        Some(ISSUER.to_owned()),
        account.to_owned(),
    )
    .expect("valid TOTP parameters")
}

/// Base32 secret and `otpauth://` URI for enrolment.
pub fn enrolment(secret: &[u8], account: &str) -> (String, String) {
    let t = totp(secret, account);
    (
        Secret::Raw(secret.to_vec()).to_encoded().to_string(),
        t.get_url(),
    )
}

/// If `code` matches the step at `now`, or one step either side, returns the matching step counter
/// (for replay suppression). Comparison is constant time per candidate.
pub fn verify(secret: &[u8], code: &str, now: u64) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let t = totp(secret, "");
    let step = now / STEP_SECS;
    let mut matched = None;
    for candidate in [step.wrapping_sub(1), step, step + 1] {
        let expected = t.generate(candidate * STEP_SECS);
        if expected.as_bytes().ct_eq(code.as_bytes()).into() && matched.is_none() {
            matched = Some(candidate);
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_adjacent_steps_only() {
        let secret = generate_secret();
        let t = totp(&secret, "x");
        let now = 1_700_000_000u64;
        let code = t.generate(now);
        assert_eq!(verify(&secret, &code, now), Some(now / STEP_SECS));
        assert!(verify(&secret, &code, now + STEP_SECS).is_some());
        assert!(verify(&secret, &code, now - STEP_SECS).is_some());
        assert!(verify(&secret, &code, now + 2 * STEP_SECS).is_none());
        assert!(verify(&secret, "12345", now).is_none());
        assert!(verify(&secret, "12345a", now).is_none());
    }

    #[test]
    fn enrolment_uri_names_issuer() {
        let (b32, uri) = enrolment(&generate_secret(), "alice@example.com");
        assert_eq!(b32.len(), 32);
        assert!(uri.starts_with("otpauth://totp/Sky"), "{uri}");
        assert!(
            uri.contains("alice%40example.com") || uri.contains("alice@example.com"),
            "{uri}"
        );
        assert!(uri.contains("issuer=Sky"), "{uri}");
    }
}
