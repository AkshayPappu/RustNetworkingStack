//! UDP headers (RFC 768). The checksum covers the IPv4 pseudo-header.
//! A computed checksum of zero is sent as 0xffff, which is one's-complement zero.

use std::net::IpAddr;

use crate::checksum::transport_checksum;
use crate::ipv4::PROTO_UDP;
use crate::stack::StackError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

pub fn parse(segment: &[u8], src: impl Into<IpAddr>, dst: impl Into<IpAddr>) -> Result<UdpPacket, StackError> {
    let src = src.into();
    let dst = dst.into();
    if segment.len() < 8 {
        return Err(StackError::Truncated);
    }
    let src_port = u16::from_be_bytes([segment[0], segment[1]]);
    let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
    let length = u16::from_be_bytes([segment[4], segment[5]]) as usize;
    if length < 8 || length > segment.len() {
        return Err(StackError::Truncated);
    }
    let checksum = u16::from_be_bytes([segment[6], segment[7]]);
    // IPv4 allows a zero checksum, which means "not computed". IPv6 does not.
    let checksum_required = matches!(src, IpAddr::V6(_)) || checksum != 0;
    if checksum_required && transport_checksum(src, dst, PROTO_UDP, &segment[..length]) != 0 {
        return Err(StackError::BadChecksum);
    }
    Ok(UdpPacket {
        src_port,
        dst_port,
        payload: segment[8..length].to_vec(),
    })
}

pub fn build(src_port: u16, dst_port: u16, payload: &[u8], src: impl Into<IpAddr>, dst: impl Into<IpAddr>) -> Result<Vec<u8>, StackError> {
    let src = src.into();
    let dst = dst.into();
    let length = 8 + payload.len();
    if length > u16::MAX as usize {
        return Err(StackError::TooBig);
    }
    let mut buf = vec![0u8; length];
    buf[0..2].copy_from_slice(&src_port.to_be_bytes());
    buf[2..4].copy_from_slice(&dst_port.to_be_bytes());
    buf[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    buf[8..].copy_from_slice(payload);
    let mut sum = transport_checksum(src, dst, PROTO_UDP, &buf);
    if sum == 0 {
        sum = 0xffff;
    }
    buf[6..8].copy_from_slice(&sum.to_be_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_roundtrip() {
        let src = std::net::Ipv4Addr::new(10, 0, 0, 1);
        let dst = std::net::Ipv4Addr::new(10, 0, 0, 2);
        let seg = build(40000, 9, b"hi", src, dst).unwrap();
        let parsed = parse(&seg, src, dst).unwrap();
        assert_eq!(parsed.src_port, 40000);
        assert_eq!(parsed.dst_port, 9);
        assert_eq!(parsed.payload, b"hi");
    }
}
