//! ICMPv6 echo and neighbor discovery (RFC 4443, RFC 4861).

use std::net::{IpAddr, Ipv6Addr};

use crate::checksum::transport_checksum;
use crate::ipv6::PROTO_ICMPV6;
use crate::stack::StackError;

pub const ECHO_REQUEST: u8 = 128;
pub const ECHO_REPLY: u8 = 129;
pub const NEIGHBOR_SOLICIT: u8 = 135;
pub const NEIGHBOR_ADVERT: u8 = 136;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmpv6Message {
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
    pub target: Option<Ipv6Addr>,
    pub rest: Vec<u8>,
}

pub fn parse(buf: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Result<Icmpv6Message, StackError> {
    if buf.len() < 8 {
        return Err(StackError::Truncated);
    }
    if transport_checksum(IpAddr::V6(src), IpAddr::V6(dst), PROTO_ICMPV6, buf) != 0 {
        return Err(StackError::BadChecksum);
    }
    let icmp_type = buf[0];
    let code = buf[1];
    let (id, seq, target, rest) = if icmp_type == ECHO_REQUEST || icmp_type == ECHO_REPLY {
        (
            u16::from_be_bytes([buf[4], buf[5]]),
            u16::from_be_bytes([buf[6], buf[7]]),
            None,
            buf[8..].to_vec(),
        )
    } else if (icmp_type == NEIGHBOR_SOLICIT || icmp_type == NEIGHBOR_ADVERT) && buf.len() >= 24 {
        let mut target = [0u8; 16];
        target.copy_from_slice(&buf[8..24]);
        (0, 0, Some(Ipv6Addr::from(target)), buf[24..].to_vec())
    } else {
        (0, 0, None, buf[8..].to_vec())
    };
    Ok(Icmpv6Message {
        icmp_type,
        code,
        id,
        seq,
        target,
        rest,
    })
}

pub fn build_echo(reply: bool, id: u16, seq: u16, payload: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let mut buf = vec![0u8; 8 + payload.len()];
    buf[0] = if reply { ECHO_REPLY } else { ECHO_REQUEST };
    buf[4..6].copy_from_slice(&id.to_be_bytes());
    buf[6..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..].copy_from_slice(payload);
    finish(src, dst, &mut buf);
    buf
}

pub fn build_neighbor_solicit(src: Ipv6Addr, dst: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let mut buf = vec![0u8; 24];
    buf[0] = NEIGHBOR_SOLICIT;
    buf[8..24].copy_from_slice(&target.octets());
    finish(src, dst, &mut buf);
    buf
}

/// Solicited, override advertisement for `target`.
pub fn build_neighbor_advert(src: Ipv6Addr, dst: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let mut buf = vec![0u8; 24];
    buf[0] = NEIGHBOR_ADVERT;
    let flags: u32 = 0x6000_0000;
    buf[4..8].copy_from_slice(&flags.to_be_bytes());
    buf[8..24].copy_from_slice(&target.octets());
    finish(src, dst, &mut buf);
    buf
}

fn finish(src: Ipv6Addr, dst: Ipv6Addr, buf: &mut [u8]) {
    let sum = transport_checksum(IpAddr::V6(src), IpAddr::V6(dst), PROTO_ICMPV6, buf);
    buf[2..4].copy_from_slice(&sum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_roundtrip() {
        let src = Ipv6Addr::new(0xfd00, 0x200, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let msg = build_echo(false, 0x5253, 2, b"rustnet", src, dst);
        let parsed = parse(&msg, src, dst).unwrap();
        assert_eq!(parsed.icmp_type, ECHO_REQUEST);
        assert_eq!(parsed.id, 0x5253);
        assert_eq!(parsed.rest, b"rustnet");
    }
}
