//! Per-session feature bits. The same layout is used in grants, device
//! policy, session tickets and the database (`int` column).

use std::fmt;

use bitflags::bitflags;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

bitflags! {
    /// Capabilities a participant may exercise in a session.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Features: u32 {
        /// See the remote screen.
        const VIEW = 1 << 0;
        /// Send mouse and keyboard input.
        const CONTROL = 1 << 1;
        /// Clipboard from client to host.
        const CLIPBOARD_IN = 1 << 2;
        /// Clipboard from host to client.
        const CLIPBOARD_OUT = 1 << 3;
        /// Files from client to host.
        const FILE_PUSH = 1 << 4;
        /// Files from host to client.
        const FILE_PULL = 1 << 5;
    }
}

const NAMES: &[(Features, &str)] = &[
    (Features::VIEW, "view"),
    (Features::CONTROL, "control"),
    (Features::CLIPBOARD_IN, "clipboard_in"),
    (Features::CLIPBOARD_OUT, "clipboard_out"),
    (Features::FILE_PUSH, "file_push"),
    (Features::FILE_PULL, "file_pull"),
];

impl Features {
    /// Every defined feature.
    pub const ALL: Features = Features::all();

    /// Names of the set bits, in canonical order.
    pub fn names(self) -> Vec<&'static str> {
        NAMES
            .iter()
            .filter(|(f, _)| self.contains(*f))
            .map(|(_, n)| *n)
            .collect()
    }

    /// Parse a single feature name.
    pub fn parse_name(name: &str) -> Option<Features> {
        NAMES.iter().find(|(_, n)| *n == name).map(|(f, _)| *f)
    }

    /// Database representation (non-negative `int`).
    pub fn to_db(self) -> i32 {
        self.bits() as i32
    }

    /// From the database representation; unknown bits are dropped.
    pub fn from_db(v: i32) -> Features {
        Features::from_bits_truncate(v.max(0) as u32)
    }
}

impl fmt::Debug for Features {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Features({})", self.names().join("|"))
    }
}

impl Serialize for Features {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_seq(self.names())
        } else {
            s.serialize_u32(self.bits())
        }
    }
}

impl<'de> Deserialize<'de> for Features {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Features;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of feature names or an integer bitmask")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Features, E> {
                let bits = u32::try_from(v).map_err(|_| E::custom("bitmask out of range"))?;
                Features::from_bits(bits).ok_or_else(|| E::custom("unknown feature bits"))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Features, A::Error> {
                let mut out = Features::empty();
                while let Some(name) = seq.next_element::<String>()? {
                    out |= Features::parse_name(&name)
                        .ok_or_else(|| de::Error::custom(format!("unknown feature `{name}`")))?;
                }
                Ok(out)
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(feature = "openapi")]
impl utoipa::PartialSchema for Features {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::{ArrayBuilder, ObjectBuilder, Type};
        ArrayBuilder::new()
            .items(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .enum_values(Some(NAMES.iter().map(|(_, n)| *n))),
            )
            .description(Some("Set of feature names"))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl utoipa::ToSchema for Features {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_name_list() {
        let f = Features::VIEW | Features::FILE_PULL;
        assert_eq!(
            serde_json::to_string(&f).unwrap(),
            r#"["view","file_pull"]"#
        );
        let back: Features = serde_json::from_str(r#"["file_pull","view"]"#).unwrap();
        assert_eq!(back, f);
        assert!(serde_json::from_str::<Features>(r#"["teleport"]"#).is_err());
    }

    #[test]
    fn db_roundtrip_drops_unknown_bits() {
        assert_eq!(Features::from_db(Features::ALL.to_db()), Features::ALL);
        assert_eq!(Features::from_db(0xFFFF), Features::ALL);
        assert_eq!(Features::from_db(-1), Features::empty());
    }
}
