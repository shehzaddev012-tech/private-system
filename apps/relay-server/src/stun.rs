//! Minimal STUN (RFC 5389) Binding server: answers a Binding Request with the
//! sender's reflexive transport address in an XOR-MAPPED-ADDRESS attribute.
//! Peers call this before hole punching. Anything that is not a well-formed
//! Binding Request is dropped silently so the service cannot be used to
//! amplify traffic.

use std::net::{IpAddr, SocketAddr};

/// Fixed magic cookie.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding Request message type.
pub const BINDING_REQUEST: u16 = 0x0001;
/// Binding Success Response message type.
pub const BINDING_SUCCESS: u16 = 0x0101;
/// XOR-MAPPED-ADDRESS attribute type.
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// SOFTWARE attribute type.
pub const ATTR_SOFTWARE: u16 = 0x8022;
/// Header length.
pub const HEADER_LEN: usize = 20;

const SOFTWARE: &[u8] = b"harbor-relay";

/// A parsed Binding Request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingRequest {
    /// 96-bit transaction id echoed in the response.
    pub transaction_id: [u8; 12],
}

/// Parse a datagram. Returns `None` for anything other than a valid Binding Request.
pub fn parse_binding_request(buf: &[u8]) -> Option<BindingRequest> {
    if buf.len() < HEADER_LEN || buf.len() > 1500 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    // Top two bits must be zero; type must be Binding Request; length must match and be 4-aligned.
    if buf[0] & 0xC0 != 0
        || msg_type != BINDING_REQUEST
        || cookie != MAGIC_COOKIE
        || !msg_len.is_multiple_of(4)
        || HEADER_LEN + msg_len != buf.len()
    {
        return None;
    }
    let mut transaction_id = [0u8; 12];
    transaction_id.copy_from_slice(&buf[8..20]);
    Some(BindingRequest { transaction_id })
}

/// Build the Binding Success Response for `req` as seen from `from`.
pub fn binding_response(req: &BindingRequest, from: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(48);
    // XOR-MAPPED-ADDRESS
    let xport = from.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let (family, xaddr): (u8, Vec<u8>) = match from.ip() {
        IpAddr::V4(ip) => (0x01, (u32::from(ip) ^ MAGIC_COOKIE).to_be_bytes().to_vec()),
        IpAddr::V6(ip) => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(&req.transaction_id);
            (
                0x02,
                ip.octets()
                    .iter()
                    .zip(mask.iter())
                    .map(|(a, b)| a ^ b)
                    .collect(),
            )
        }
    };
    push_attr(&mut attrs, ATTR_XOR_MAPPED_ADDRESS, &{
        let mut v = vec![0u8, family];
        v.extend_from_slice(&xport.to_be_bytes());
        v.extend_from_slice(&xaddr);
        v
    });
    push_attr(&mut attrs, ATTR_SOFTWARE, SOFTWARE);

    let mut out = Vec::with_capacity(HEADER_LEN + attrs.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&req.transaction_id);
    out.extend_from_slice(&attrs);
    out
}

fn push_attr(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - value.len() % 4) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

/// Client side: build a Binding Request with a random transaction id.
pub fn build_binding_request(transaction_id: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&transaction_id);
    out
}

/// Client side: extract the reflexive address from a Binding Success Response.
pub fn parse_binding_response(buf: &[u8], expected_tid: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != BINDING_SUCCESS || &buf[8..20] != expected_tid {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let mut attrs = buf.get(HEADER_LEN..HEADER_LEN + len)?;
    while attrs.len() >= 4 {
        let ty = u16::from_be_bytes([attrs[0], attrs[1]]);
        let alen = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        let value = attrs.get(4..4 + alen)?;
        if ty == ATTR_XOR_MAPPED_ADDRESS && value.len() >= 8 {
            let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
            let ip = match value[1] {
                0x01 if value.len() == 8 => IpAddr::from(
                    (u32::from_be_bytes([value[4], value[5], value[6], value[7]]) ^ MAGIC_COOKIE)
                        .to_be_bytes(),
                ),
                0x02 if value.len() == 20 => {
                    let mut mask = [0u8; 16];
                    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                    mask[4..].copy_from_slice(expected_tid);
                    let mut o = [0u8; 16];
                    for (i, b) in o.iter_mut().enumerate() {
                        *b = value[4 + i] ^ mask[i];
                    }
                    IpAddr::from(o)
                }
                _ => return None,
            };
            return Some(SocketAddr::new(ip, port));
        }
        let padded = alen + (4 - alen % 4) % 4;
        attrs = attrs.get(4 + padded..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_roundtrip_v4_and_v6() {
        let tid = [7u8; 12];
        let req_bytes = build_binding_request(tid);
        let req = parse_binding_request(&req_bytes).unwrap();
        assert_eq!(req.transaction_id, tid);
        for from in ["203.0.113.9:40001", "[2001:db8::1]:5555"] {
            let from: SocketAddr = from.parse().unwrap();
            let resp = binding_response(&req, from);
            assert_eq!(parse_binding_response(&resp, &tid), Some(from));
            assert_eq!(resp.len() % 4, 0);
        }
    }

    #[test]
    fn rejects_malformed_and_non_binding() {
        assert!(parse_binding_request(&[]).is_none());
        let mut r = build_binding_request([1; 12]);
        r[1] = 0x02; // not a Binding Request
        assert!(parse_binding_request(&r).is_none());
        let mut r = build_binding_request([1; 12]);
        r[4] = 0; // bad cookie
        assert!(parse_binding_request(&r).is_none());
        let mut r = build_binding_request([1; 12]);
        r.push(0); // length mismatch
        assert!(parse_binding_request(&r).is_none());
        let wrong_tid = binding_response(
            &BindingRequest {
                transaction_id: [1; 12],
            },
            "1.2.3.4:5".parse().unwrap(),
        );
        assert!(parse_binding_response(&wrong_tid, &[2; 12]).is_none());
    }
}
