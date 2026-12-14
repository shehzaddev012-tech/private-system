//! Access passwords: a random one on first run, or anything the owner chooses. The exact
//! text is stretched into the Noise pre-shared key.

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use harbor_crypto::random;
use zeroize::Zeroizing;

/// No 0/O/1/I in the generated one, so a password read aloud is not misread.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// Characters in the generated password.
pub const LENGTH: usize = 10;
/// A chosen password must be at least this long, and at most this long.
pub const MIN_LENGTH: usize = 6;
pub const MAX_LENGTH: usize = 64;

/// A fresh random password for first run.
pub fn generate() -> String {
    let bytes = random::bytes::<LENGTH>();
    bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect()
}

/// Shown to a person: exactly the password, so what they set is what they see and share.
pub fn display(password: &str) -> String {
    password.to_string()
}

/// Accept a password exactly as typed, only trimming spaces at the ends. Case and symbols
/// are kept, so "Zrx9@kp2" stays "Zrx9@kp2". `None` if it is too short or too long.
pub fn normalize(typed: &str) -> Option<String> {
    let clean = typed.trim();
    let len = clean.chars().count();
    (MIN_LENGTH..=MAX_LENGTH)
        .contains(&len)
        .then(|| clean.to_string())
}

/// Memory-hard stretch of `password`, bound to the host `id`. Takes about 100 ms, which
/// makes guessing a captured handshake offline impractical.
pub fn psk(id: u32, password: &str) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = format!("harbor-psk-v1:{id}");
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt.as_bytes(), &mut *out)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_passwords_are_accepted_and_differ() {
        let a = generate();
        assert_eq!(a.chars().count(), LENGTH);
        assert_eq!(normalize(&a).as_deref(), Some(a.as_str()));
        assert_ne!(a, generate());
    }

    #[test]
    fn too_short_or_too_long_is_rejected() {
        assert_eq!(normalize(""), None);
        assert_eq!(normalize("abc"), None);
        assert_eq!(normalize(&"x".repeat(MAX_LENGTH + 1)), None);
    }

    /// Any password is kept exactly as typed (case and symbols), only trimmed at the ends.
    #[test]
    fn password_is_kept_exactly() {
        assert_eq!(normalize("Zrx9@kp2").as_deref(), Some("Zrx9@kp2"));
        assert_eq!(normalize("  my pass 1! ").as_deref(), Some("my pass 1!"));
        assert_eq!(normalize("MixedCASE99").as_deref(), Some("MixedCASE99"));
        assert_eq!(display("Zrx9@kp2"), "Zrx9@kp2");
    }

    #[test]
    fn key_depends_on_password_and_id() {
        let base = psk(123_456_789, "Zrx9@kp2").unwrap();
        assert_eq!(*base, *psk(123_456_789, "Zrx9@kp2").unwrap());
        // Case matters now: a different case is a different key.
        assert_ne!(*base, *psk(123_456_789, "zrx9@kp2").unwrap());
        assert_ne!(*base, *psk(123_456_780, "Zrx9@kp2").unwrap());
    }
}
