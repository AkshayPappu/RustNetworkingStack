//! IPv6 headers (RFC 8200). The header has no checksum. The next-header
//! field says what follows. This stack accepts only TCP, UDP, and ICMPv6.

use std::net::Ipv6Addr;

use crate::stack::StackError;

pub const HEADER_LEN: usize = 40;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
pub const PROTO_FRAGMENT: u8 = 44;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub next_header: u8,
    pub hop_limit: u8,
    pub payload_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Packet {
    pub header: Ipv6Header,
    pub payload: Vec<u8>,
}

pub fn parse(buf: &[u8]) -> Result<Ipv6Packet, StackError> {
    if buf.len() < HEADER_LEN {
        return Err(StackError::Truncated);
    }
    if buf[0] >> 4 != 6 {
        return Err(StackError::BadHeader);
    }
    let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if HEADER_LEN + payload_len > buf.len() {
        return Err(StackError::Truncated);
    }
    let next_header = buf[6];
    if next_header == PROTO_FRAGMENT {
        return Err(StackError::BadHeader);
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&buf[8..24]);
    dst.copy_from_slice(&buf[24..40]);
    Ok(Ipv6Packet {
        header: Ipv6Header {
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
            next_header,
            hop_limit: buf[7],
            payload_len,
        },
        payload: buf[HEADER_LEN..HEADER_LEN + payload_len].to_vec(),
    })
}

pub fn build(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, hop_limit: u8, payload: &[u8]) -> Result<Vec<u8>, StackError> {
    if payload.len() > u16::MAX as usize {
        return Err(StackError::TooBig);
    }
    let mut buf = vec![0u8; HEADER_LEN + payload.len()];
    buf[0] = 0x60;
    buf[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    buf[6] = next_header;
    buf[7] = hop_limit;
    buf[8..24].copy_from_slice(&src.octets());
    buf[24..40].copy_from_slice(&dst.octets());
    buf[HEADER_LEN..].copy_from_slice(payload);
    Ok(buf)
}

pub fn solicited_node(addr: Ipv6Addr) -> Ipv6Addr {
    let o = addr.octets();
    Ipv6Addr::from([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, o[13], o[14], o[15]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let src = Ipv6Addr::new(0xfd00, 0x200, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let packet = build(src, dst, PROTO_ICMPV6, 64, b"hi").unwrap();
        let parsed = parse(&packet).unwrap();
        assert_eq!(parsed.header.src, src);
        assert_eq!(parsed.header.dst, dst);
        assert_eq!(parsed.header.next_header, PROTO_ICMPV6);
        assert_eq!(parsed.payload, b"hi");
    }
}
