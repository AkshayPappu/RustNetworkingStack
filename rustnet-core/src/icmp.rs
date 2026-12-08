//! ICMPv4 echo and destination unreachable (RFC 792).

use crate::checksum::internet_checksum;
use crate::stack::StackError;

pub const ECHO_REPLY: u8 = 0;
pub const DEST_UNREACHABLE: u8 = 3;
pub const ECHO_REQUEST: u8 = 8;
pub const PORT_UNREACHABLE: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpMessage {
    pub icmp_type: u8,
    pub code: u8,
    /// Echo identifier. Zero for destination unreachable.
    pub id: u16,
    /// Echo sequence. Zero for destination unreachable.
    pub seq: u16,
    /// Bytes after the 8-byte ICMP header. For echo this is the ping payload.
    /// For destination unreachable it is the quoted IP header and 8 bytes.
    pub rest: Vec<u8>,
}

pub fn parse(buf: &[u8]) -> Result<IcmpMessage, StackError> {
    if buf.len() < 8 {
        return Err(StackError::Truncated);
    }
    if internet_checksum(buf) != 0 {
        return Err(StackError::BadChecksum);
    }
    let icmp_type = buf[0];
    let code = buf[1];
    let (id, seq, rest) = if icmp_type == ECHO_REQUEST || icmp_type == ECHO_REPLY {
        (
            u16::from_be_bytes([buf[4], buf[5]]),
            u16::from_be_bytes([buf[6], buf[7]]),
            buf[8..].to_vec(),
        )
    } else {
        (0, 0, buf[8..].to_vec())
    };
    Ok(IcmpMessage {
        icmp_type,
        code,
        id,
        seq,
        rest,
    })
}

pub fn build_echo(reply: bool, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 8 + payload.len()];
    buf[0] = if reply { ECHO_REPLY } else { ECHO_REQUEST };
    buf[4..6].copy_from_slice(&id.to_be_bytes());
    buf[6..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..].copy_from_slice(payload);
    let sum = internet_checksum(&buf);
    buf[2..4].copy_from_slice(&sum.to_be_bytes());
    buf
}

/// Type 3, code 3. `quoted` is the original IPv4 header plus the first 8 payload bytes.
pub fn build_port_unreachable(quoted: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 8 + quoted.len()];
    buf[0] = DEST_UNREACHABLE;
    buf[1] = PORT_UNREACHABLE;
    buf[8..].copy_from_slice(quoted);
    let sum = internet_checksum(&buf);
    buf[2..4].copy_from_slice(&sum.to_be_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_roundtrip() {
        let msg = build_echo(false, 0x1234, 7, b"rustnet");
        let parsed = parse(&msg).unwrap();
        assert_eq!(parsed.icmp_type, ECHO_REQUEST);
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.rest, b"rustnet");
    }
}
