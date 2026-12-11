//! Access passwords: generated on first run or chosen by the owner, and stretched into the
//! Noise pre-shared key.

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use harbor_crypto::random;
use zeroize::Zeroizing;

/// No 0/O/1/I so a password read aloud or retyped is not misread.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// Characters in a generated password: 12 x 5 bits = 60 bits.
pub const LENGTH: usize = 12;
/// A chosen password may be this short or this long.
pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 24;

/// A fresh random password, as 12 uppercase characters.
pub fn generate() -> String {
    let bytes = random::bytes::<LENGTH>();
    bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect()
}

/// `ABCD-EFGH-JKLM` for showing to a person.
pub fn display(password: &str) -> String {
    password
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// Uppercase with everything but letters and digits (dashes, spaces) removed. `None` if it
/// cannot be a password: too short, too long, or using 0, 1, O or I.
pub fn normalize(typed: &str) -> Option<String> {
    let clean: String = typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    ((MIN_LENGTH..=MAX_LENGTH).contains(&clean.len())
        && clean.bytes().all(|b| ALPHABET.contains(&b)))
    .then_some(clean)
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
    fn generated_passwords_normalize_and_differ() {
        let a = generate();
        assert_eq!(normalize(&display(&a)).as_deref(), Some(a.as_str()));
        assert_eq!(
            normalize(&display(&a).to_lowercase()).as_deref(),
            Some(a.as_str())
        );
        assert_ne!(a, generate());
        assert_eq!(display("ABCDEFGHJKLM"), "ABCD-EFGH-JKLM");
    }

    #[test]
    fn bad_passwords_are_rejected() {
        for typed in [
            "",
            "ABC",
            "ABCDEFG",
            "ABCDEFGHJKL0",
            "ABCDEFGHJKLMNPQRSTUVWXYZ2",
            "ABCD EFG!",
        ] {
            assert_eq!(normalize(typed), None, "{typed}");
        }
    }

    /// A chosen password keeps working typed in any case, with spaces or dashes, from 8
    /// to 24 characters.
    #[test]
    fn chosen_passwords_normalize() {
        assert_eq!(normalize("my secret 99").as_deref(), Some("MYSECRET99"));
        assert_eq!(normalize("abcdefgh").as_deref(), Some("ABCDEFGH"));
        assert_eq!(
            normalize("abcdefghjklmnpqrstuvwxyz").as_deref(),
            Some("ABCDEFGHJKLMNPQRSTUVWXYZ")
        );
    }

    #[test]
    fn key_depends_on_password_and_id() {
        let base = psk(123_456_789, "ABCDEFGHJKLM").unwrap();
        assert_eq!(*base, *psk(123_456_789, "ABCDEFGHJKLM").unwrap());
        assert_ne!(*base, *psk(123_456_789, "ABCDEFGHJKLN").unwrap());
        assert_ne!(*base, *psk(123_456_780, "ABCDEFGHJKLM").unwrap());
    }
}
