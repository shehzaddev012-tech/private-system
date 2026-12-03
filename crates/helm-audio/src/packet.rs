//! Wire format of one audio packet.
//!
//! Every packet carries exactly one 20 ms Opus frame (48 kHz, mono):
//!
//! ```text
//! offset  size  field
//! 0       1     version        = 1
//! 1       1     flags          bit 0: START (first packet of a new capture session; the
//!                              receiver resynchronises its sequence counter)
//!                              bit 1: PAUSE (sender may stop sending after this packet
//!                              because the input is silent; running dry afterwards is not
//!                              an underrun), other bits 0
//! 2       4     seq            u32 little endian, +1 per 20 ms frame, wraps around
//! 6       n     opus payload   1..=1275 bytes, one 20 ms frame
//! ```
//!
//! The transport (reliable, ordered) delivers each packet as one opaque message; it must
//! preserve packet boundaries. A sender never skips sequence numbers unless it drops
//! packets on purpose (e.g. under congestion); the receiver conceals such gaps.
//! Periods of digital silence may be not sent at all, without advancing `seq`.

/// Version byte of the current format.
pub const VERSION: u8 = 1;
/// Header length in bytes.
pub const HEADER_LEN: usize = 6;
/// Largest Opus payload of a single frame (RFC 6716, section 3.4).
pub const MAX_PAYLOAD: usize = 1275;
/// Flag: first packet of a capture session.
pub const FLAG_START: u8 = 0x01;
/// Flag: the sender pauses (silence) after this packet.
pub const FLAG_PAUSE: u8 = 0x02;

/// A parsed packet borrowing its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Frame sequence number.
    pub seq: u32,
    /// Header flags (see [`FLAG_START`]).
    pub flags: u8,
    /// One Opus frame.
    pub payload: &'a [u8],
}

impl Packet<'_> {
    /// True if the START flag is set.
    pub fn is_start(&self) -> bool {
        self.flags & FLAG_START != 0
    }
}

/// Builds a packet into a new vector.
pub fn encode(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.push(VERSION);
    out.push(flags);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses a packet. Returns `None` for wrong version, truncated or oversized packets.
pub fn decode(bytes: &[u8]) -> Option<Packet<'_>> {
    if bytes.len() <= HEADER_LEN || bytes.len() > HEADER_LEN + MAX_PAYLOAD {
        return None;
    }
    if bytes[0] != VERSION {
        return None;
    }
    let seq = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    Some(Packet {
        seq,
        flags: bytes[1],
        payload: &bytes[HEADER_LEN..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let p = encode(0xDEAD_BEEF, FLAG_START, &[1, 2, 3]);
        assert_eq!(p.len(), HEADER_LEN + 3);
        let d = decode(&p).unwrap();
        assert_eq!(d.seq, 0xDEAD_BEEF);
        assert!(d.is_start());
        assert_eq!(d.payload, &[1, 2, 3]);
    }

    #[test]
    fn rejects_bad_packets() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[VERSION, 0, 0, 0, 0, 0]).is_none(), "empty payload");
        assert!(decode(&[9, 0, 0, 0, 0, 0, 1]).is_none(), "wrong version");
        let big = encode(1, 0, &[0u8; MAX_PAYLOAD + 1]);
        assert!(decode(&big).is_none());
        let max = encode(1, 0, &[0u8; MAX_PAYLOAD]);
        assert!(decode(&max).is_some());
    }
}
