//! Internal helper macros.

/// Implements `as_str`, `VARIANTS`, `FromStr` and `Display` for a fieldless
/// enum whose labels match its snake_case serde names and the database enum.
macro_rules! str_enum {
    ($t:ty { $($v:ident => $s:literal),+ $(,)? }) => {
        impl $t {
            /// Canonical snake_case name, identical to the database enum label.
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$v => $s,)+ }
            }
            /// Every variant.
            pub const VARIANTS: &'static [$t] = &[$(Self::$v,)+];
        }
        impl ::std::str::FromStr for $t {
            type Err = $crate::policy::UnknownVariant;
            fn from_str(s: &str) -> Result<Self, $crate::policy::UnknownVariant> {
                match s { $($s => Ok(Self::$v),)+ _ => Err($crate::policy::UnknownVariant(s.to_owned())) }
            }
        }
        impl ::std::fmt::Display for $t {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result { f.write_str(self.as_str()) }
        }
    };
}
