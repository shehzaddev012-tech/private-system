//! Harbor relay library: STUN Binding (reflexive address discovery) and relay
//! token verification. The QUIC byte relay itself is added in Phase 3.

#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

pub mod config;
pub mod stun;
pub mod token;
