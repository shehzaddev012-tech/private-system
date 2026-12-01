//! Harbor wire contract.
//!
//! This crate defines every type that crosses a process boundary in Harbor:
//! feature bits, device policy documents, session tickets and relay tokens,
//! the control-plane JSON API, and the device WebSocket messages. It depends
//! on nothing else in Harbor so that every binary can share it.
//!
//! Peer-to-peer data-plane messages (Protocol Buffers) are added in Phase 2.

#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[macro_use]
mod macros;

pub mod api;
pub mod bytes;
pub mod features;
pub mod policy;
pub mod ticket;
pub mod ws;

/// Protocol version negotiated between peers and with the control plane.
/// Bumped only for incompatible changes.
pub const PROTOCOL_VERSION: u32 = 1;

/// Control-plane REST API path prefix.
pub const API_PREFIX: &str = "/v1";

pub use bytes::Key32;
pub use features::Features;
pub use policy::{ConcurrencyPolicy, ConsentPolicy, DevicePolicy};
pub use ticket::{
    Leg, ParticipantRole, PublicKeys, RelayHint, RelayToken, SessionTicket, SignedEnvelope,
};
