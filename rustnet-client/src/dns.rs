//! A stub DNS codec. The query goes to a recursive resolver such as 1.1.1.1.
//! This module does not walk the DNS tree and does not cache answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsReply {
    pub id: u16,
    pub truncated: bool,
    pub rcode: u16,
    pub addresses: Vec<IpAddr>,
}

pub fn query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut out, name)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

pub fn parse(buf: &[u8]) -> Result<DnsReply, String> {
    if buf.len() < 12 {
        return Err("dns response is short".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let rcode = flags & 0x000f;
    let mut i = 12;
    for _ in 0..qd {
        skip_name(buf, &mut i)?;
        i = i.checked_add(4).ok_or("dns question runs past the packet")?;
        if i > buf.len() {
            return Err("dns question runs past the packet".into());
        }
    }
    let mut addresses = Vec::new();
    for _ in 0..an {
        skip_name(buf, &mut i)?;
        if i + 10 > buf.len() {
            return Err("dns answer runs past the packet".into());
        }
        let rtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        i += 10;
        if i + rdlen > buf.len() {
            return Err("dns rdata runs past the packet".into());
        }
        let rdata = &buf[i..i + rdlen];
        if rtype == TYPE_A && rdlen == 4 {
            addresses.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])));
        } else if rtype == TYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        i += rdlen;
    }
    Ok(DnsReply {
        id,
        truncated: flags & 0x0200 != 0,
        rcode,
        addresses,
    })
}

fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err("dns name is empty or too long".into());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("dns label is empty or too long".into());
        }
        if !label.bytes().all(|b| b.is_ascii() && b != b'.') {
            return Err("dns name is not ascii".into());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

fn skip_name(buf: &[u8], i: &mut usize) -> Result<(), String> {
    let mut jumps = 0;
    let mut pos = *i;
    let mut advanced = false;
    loop {
        if pos >= buf.len() {
            return Err("dns name runs past the packet".into());
        }
        let len = buf[pos];
        if len == 0 {
            if !advanced {
                *i = pos + 1;
            }
            return Ok(());
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err("dns pointer is truncated".into());
            }
            if !advanced {
                *i = pos + 2;
                advanced = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err("dns pointer loop".into());
            }
            pos = (((len as usize) & 0x3f) << 8) | buf[pos + 1] as usize;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err("dns name has an unsupported label".into());
        }
        pos += 1 + len as usize;
        if !advanced {
            *i = pos;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_record() {
        let packet = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a', b'm', b'p',
            b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
        ];
        let reply = parse(&packet).unwrap();
        assert_eq!(reply.id, 0x1234);
        assert!(!reply.truncated);
        assert_eq!(reply.addresses, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn query_encodes_the_name() {
        let packet = query(7, "www.atptour.com", TYPE_A).unwrap();
        assert_eq!(&packet[..2], &7u16.to_be_bytes());
        assert!(packet.windows(4).any(|w| w == b"\x03www"));
        assert!(packet.windows(8).any(|w| w == b"\x07atptour"));
    }

    #[test]
    fn truncated_flag_is_visible() {
        let mut packet = query(1, "example.com", TYPE_AAAA).unwrap();
        packet[2] = 0x83;
        packet[3] = 0x80;
        let reply = parse(&packet).unwrap();
        assert!(reply.truncated);
        assert!(reply.addresses.is_empty());
    }
}
