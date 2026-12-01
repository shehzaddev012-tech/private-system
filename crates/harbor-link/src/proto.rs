//! Hub wire protocol. All integers are big-endian.
//!
//! * Host: `OP_HOST pubkey[32]` -> hub `nonce[32]`; host `signature[64]` over
//!   `REGISTER_CONTEXT || nonce`; hub `status[1] id[4]`. The connection then stays open:
//!   hub sends `MSG_INCOMING ticket[16] viewer_ip[16]`, host sends `MSG_PING` now and then.
//! * Viewer: `OP_VIEW id[4]` -> hub `status[1]`; later `PAIRED` once the host has answered.
//! * Host answering an incoming ticket opens a new connection: `OP_ACCEPT ticket[16]`
//!   -> hub `PAIRED`. After `PAIRED` both sockets are joined and the hub copies bytes.

/// First byte: a host registering and listening.
pub const OP_HOST: u8 = 1;
/// First byte: a viewer asking for a host.
pub const OP_VIEW: u8 = 2;
/// First byte: a host answering an incoming ticket.
pub const OP_ACCEPT: u8 = 3;

/// Hub to host: someone wants to connect.
pub const MSG_INCOMING: u8 = 0x10;
/// Host to hub: still here.
pub const MSG_PING: u8 = 0x20;

/// Sent by the hub to both sides when they are joined.
pub const PAIRED: u8 = 0xA5;
/// Reply status: fine.
pub const STATUS_OK: u8 = 0;
/// Reply status: no such host online.
pub const STATUS_OFFLINE: u8 = 1;
/// Reply status: refused (too many requests or the hub is full).
pub const STATUS_BUSY: u8 = 2;
/// Reply status: signature did not verify.
pub const STATUS_DENIED: u8 = 3;

/// Host to viewer, first byte after pairing: go ahead.
pub const HOST_READY: u8 = b'K';
/// Host to viewer, first byte after pairing: already in a session.
pub const HOST_BUSY: u8 = b'B';

/// Signed by a host to prove it owns its key.
pub const REGISTER_CONTEXT: &[u8] = b"harbor-hub-v1 register";
/// Port the hub listens on unless told otherwise.
pub const DEFAULT_PORT: u16 = 47900;
/// Smallest host id (nine digits).
pub const ID_MIN: u32 = 100_000_000;
/// Largest host id.
pub const ID_MAX: u32 = 999_999_999;

/// The message a host signs for `nonce`.
pub fn register_message(nonce: &[u8; 32]) -> Vec<u8> {
    let mut message = REGISTER_CONTEXT.to_vec();
    message.extend_from_slice(nonce);
    message
}

/// `123456789` as `123 456 789`.
pub fn format_id(id: u32) -> String {
    let digits = id.to_string();
    format!("{} {} {}", &digits[..3], &digits[3..6], &digits[6..])
}

/// Accepts `123 456 789`, `123-456-789` and `123456789`.
pub fn parse_id(text: &str) -> Option<u32> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let id: u32 = digits.parse().ok()?;
    ((ID_MIN..=ID_MAX).contains(&id) && digits.len() == 9).then_some(id)
}

/// `host`, `host:port` or `[v6]:port`, with the default port added when missing.
pub fn with_default_port(hub: &str) -> String {
    let hub = hub.trim();
    let has_port = match hub.rsplit_once(':') {
        Some((head, tail)) => {
            tail.chars().all(|c| c.is_ascii_digit())
                && !tail.is_empty()
                && (!head.contains(':') || head.ends_with(']'))
        }
        None => false,
    };
    if has_port {
        hub.to_string()
    } else if hub.contains(':') && !hub.starts_with('[') {
        format!("[{hub}]:{DEFAULT_PORT}")
    } else {
        format!("{hub}:{DEFAULT_PORT}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_format_and_parse() {
        assert_eq!(format_id(123_456_789), "123 456 789");
        for text in ["123456789", "123 456 789", " 123-456-789 "] {
            assert_eq!(parse_id(text), Some(123_456_789));
        }
        for text in ["", "12345678", "1234567890", "099999999", "abc", "12 34"] {
            assert_eq!(parse_id(text), None, "{text}");
        }
    }

    #[test]
    fn default_port_is_added_once() {
        assert_eq!(with_default_port("1.2.3.4"), "1.2.3.4:47900");
        assert_eq!(with_default_port("1.2.3.4:5000"), "1.2.3.4:5000");
        assert_eq!(
            with_default_port("hub.example.com"),
            "hub.example.com:47900"
        );
        assert_eq!(with_default_port("::1"), "[::1]:47900");
        assert_eq!(with_default_port("[::1]:80"), "[::1]:80");
    }
}
