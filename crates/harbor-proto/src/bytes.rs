//! Fixed-size byte newtypes with format-aware serde: hex in human-readable
//! formats (JSON), raw bytes in binary formats (CBOR).

use std::fmt;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// A 32-byte value (public key, nonce, hash).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key32(pub [u8; 32]);

impl Key32 {
    /// Borrow the raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex encoding.
    pub fn to_hex(&self) -> String {
        data_encoding::HEXLOWER.encode(&self.0)
    }

    /// Parse from hex (either case).
    pub fn from_hex(s: &str) -> Result<Self, ParseKeyError> {
        let bytes = data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|_| ParseKeyError::InvalidHex)?;
        Self::from_slice(&bytes)
    }

    /// Build from a slice that must be exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ParseKeyError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ParseKeyError::WrongLength(bytes.len()))?;
        Ok(Self(arr))
    }
}

/// Error parsing a [`Key32`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseKeyError {
    /// Not valid hex.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// Decoded to the wrong number of bytes.
    #[error("expected 32 bytes, got {0}")]
    WrongLength(usize),
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key32({}…)", &self.to_hex()[..16])
    }
}

impl fmt::Display for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl From<[u8; 32]> for Key32 {
    fn from(v: [u8; 32]) -> Self {
        Self(v)
    }
}

impl AsRef<[u8]> for Key32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for Key32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&self.to_hex())
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Key32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Key32;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 bytes as hex string or byte string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Key32, E> {
                Key32::from_hex(v).map_err(E::custom)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Key32, E> {
                Key32::from_slice(v).map_err(E::custom)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Key32, A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(33, &self));
                }
                Ok(Key32(out))
            }
        }
        if d.is_human_readable() {
            d.deserialize_str(V)
        } else {
            d.deserialize_bytes(V)
        }
    }
}

#[cfg(feature = "openapi")]
impl utoipa::PartialSchema for Key32 {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::{ObjectBuilder, SchemaFormat, Type};
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::Custom("hex".into())))
            .description(Some("32 bytes, lowercase hex (64 characters)"))
            .min_length(Some(64))
            .max_length(Some(64))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl utoipa::ToSchema for Key32 {}

/// Byte vectors as byte strings in CBOR and base64url in JSON.
pub mod b64bytes {
    use serde::{de, Deserialize, Deserializer, Serializer};

    /// Serialize bytes.
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&data_encoding::BASE64URL_NOPAD.encode(v))
        } else {
            s.serialize_bytes(v)
        }
    }

    /// Deserialize bytes.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            data_encoding::BASE64URL_NOPAD
                .decode(s.as_bytes())
                .map_err(de::Error::custom)
        } else {
            struct V;
            impl<'de> de::Visitor<'de> for V {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("byte string")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                    Ok(v.to_vec())
                }
                fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                    Ok(v)
                }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                    let mut out = Vec::new();
                    while let Some(b) = seq.next_element::<u8>()? {
                        out.push(b);
                    }
                    Ok(out)
                }
            }
            d.deserialize_bytes(V)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_is_hex() {
        let k = Key32([7u8; 32]);
        let s = serde_json::to_string(&k).unwrap();
        assert_eq!(s, format!("\"{}\"", "07".repeat(32)));
        let back: Key32 = serde_json::from_str(&s).unwrap();
        assert_eq!(back, k);
    }

    #[test]
    fn cbor_roundtrip_is_bytes() {
        let k = Key32([9u8; 32]);
        let mut buf = Vec::new();
        ciborium::into_writer(&k, &mut buf).unwrap();
        // CBOR byte string header for 32 bytes is 0x58 0x20.
        assert_eq!(&buf[..2], &[0x58, 0x20]);
        let back: Key32 = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back, k);
    }

    #[test]
    fn rejects_wrong_length() {
        assert_eq!(Key32::from_hex("abcd"), Err(ParseKeyError::WrongLength(2)));
        assert!(serde_json::from_str::<Key32>("\"zz\"").is_err());
    }
}
