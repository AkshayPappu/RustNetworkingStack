//! Internet checksum from RFC 1071.
//!
//! Sum 16-bit big-endian words, fold the carries back in, then take the
//! one's complement. A valid header, checksum field included, sums to zero.

/// Checksum of `data`. An odd trailing byte is treated as the high byte of a word.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// TCP/UDP/ICMPv6 checksum over the pseudo-header plus the transport segment.
///
/// `segment` is the header and payload, checksum field already set to zero
/// when computing a value to transmit. IPv4 and IPv6 use different pseudo-headers.
pub fn transport_checksum(src: std::net::IpAddr, dst: std::net::IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    match (src, dst) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
            let mut buf = Vec::with_capacity(12 + segment.len());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.push(0);
            buf.push(protocol);
            buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
            buf.extend_from_slice(segment);
            internet_checksum(&buf)
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            let mut buf = Vec::with_capacity(40 + segment.len());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, protocol]);
            buf.extend_from_slice(segment);
            internet_checksum(&buf)
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_vector() {
        // RFC 1071 section 3: 0001 + f203 + f4f5 + f6f7 folds to 0xddf2,
        // and the one's complement is 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn odd_length_pads_a_zero_low_byte() {
        // 0x0100 is the padded form of a lone 0x01.
        assert_eq!(internet_checksum(&[0x01]), internet_checksum(&[0x01, 0x00]));
    }
}
