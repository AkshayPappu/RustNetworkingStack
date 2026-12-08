//! IPv4 header parse and build (RFC 791).
//!
//! The stack is an endpoint. It does not forward, and it drops fragments.
//! Headers we transmit are 20 bytes with the Don't Fragment bit set.

use std::net::Ipv4Addr;

use crate::checksum::internet_checksum;
use crate::stack::StackError;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const HEADER_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub header_len: usize,
    pub total_length: u16,
    pub identification: u16,
    pub df: bool,
    pub mf: bool,
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Packet {
    pub header: Ipv4Header,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Ipv4Params<'a> {
    pub identification: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub df: bool,
    pub payload: &'a [u8],
}

pub fn parse(buf: &[u8]) -> Result<Ipv4Packet, StackError> {
    let header = parse_header(buf)?;
    let total_length = header.total_length as usize;
    if total_length < header.header_len || total_length > buf.len() {
        return Err(StackError::Truncated);
    }
    Ok(Ipv4Packet {
        payload: buf[header.header_len..total_length].to_vec(),
        header,
    })
}

/// Parse an IPv4 header without requiring the full datagram to be present.
/// ICMP quotes only the header plus 8 bytes, so `total_length` may exceed `buf`.
pub fn parse_header(buf: &[u8]) -> Result<Ipv4Header, StackError> {
    if buf.len() < HEADER_LEN {
        return Err(StackError::Truncated);
    }
    let version = buf[0] >> 4;
    let ihl = (buf[0] & 0x0f) as usize;
    let header_len = ihl * 4;
    if version != 4 || ihl < 5 || header_len > buf.len() {
        return Err(StackError::BadHeader);
    }
    let total_length = u16::from_be_bytes([buf[2], buf[3]]);
    if (total_length as usize) < header_len {
        return Err(StackError::Truncated);
    }
    if internet_checksum(&buf[..header_len]) != 0 {
        return Err(StackError::BadChecksum);
    }
    let flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
    Ok(Ipv4Header {
        header_len,
        total_length,
        identification: u16::from_be_bytes([buf[4], buf[5]]),
        df: flags_frag & 0x4000 != 0,
        mf: flags_frag & 0x2000 != 0,
        fragment_offset: flags_frag & 0x1fff,
        ttl: buf[8],
        protocol: buf[9],
        src: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        dst: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
    })
}

pub fn build(params: Ipv4Params<'_>) -> Result<Vec<u8>, StackError> {
    let total = HEADER_LEN + params.payload.len();
    if total > u16::MAX as usize {
        return Err(StackError::TooBig);
    }
    let mut buf = vec![0u8; total];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&params.identification.to_be_bytes());
    let flags: u16 = if params.df { 0x4000 } else { 0 };
    buf[6..8].copy_from_slice(&flags.to_be_bytes());
    buf[8] = params.ttl;
    buf[9] = params.protocol;
    buf[12..16].copy_from_slice(&params.src.octets());
    buf[16..20].copy_from_slice(&params.dst.octets());
    let sum = internet_checksum(&buf[..HEADER_LEN]);
    buf[10..12].copy_from_slice(&sum.to_be_bytes());
    buf[HEADER_LEN..].copy_from_slice(params.payload);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_header_checksum() {
        // 20-byte header, id 1, DF, TTL 64, ICMP, 10.200.0.2 -> 1.1.1.1.
        // Independent sum of the zeroed header is 0xd1e2, complement 0x2e1d.
        let pkt = build(Ipv4Params {
            identification: 1,
            ttl: 64,
            protocol: PROTO_ICMP,
            src: Ipv4Addr::new(10, 200, 0, 2),
            dst: Ipv4Addr::new(1, 1, 1, 1),
            df: true,
            payload: &[],
        })
        .unwrap();
        assert_eq!(
            pkt,
            [
                0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01, 0x2e, 0x1d, 0x0a, 0xc8,
                0x00, 0x02, 0x01, 0x01, 0x01, 0x01,
            ]
        );
        let parsed = parse(&pkt).unwrap();
        assert_eq!(parsed.header.src, Ipv4Addr::new(10, 200, 0, 2));
        assert!(parsed.header.df);
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn bad_checksum_is_rejected() {
        let mut pkt = build(Ipv4Params {
            identification: 1,
            ttl: 64,
            protocol: PROTO_ICMP,
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            df: true,
            payload: &[1, 2, 3, 4],
        })
        .unwrap();
        pkt[10] ^= 0xff;
        assert!(matches!(parse(&pkt), Err(StackError::BadChecksum)));
    }

    #[test]
    fn fragment_flag_is_visible() {
        let mut pkt = build(Ipv4Params {
            identification: 7,
            ttl: 32,
            protocol: PROTO_UDP,
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            df: false,
            payload: &[],
        })
        .unwrap();
        // Set More Fragments and recompute the header checksum.
        pkt[6] = 0x20;
        pkt[10] = 0;
        pkt[11] = 0;
        let sum = internet_checksum(&pkt[..HEADER_LEN]);
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        let parsed = parse(&pkt).unwrap();
        assert!(parsed.header.mf);
        assert_eq!(parsed.header.identification, 7);
    }
}
