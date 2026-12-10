use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PIPE_NAME: &str = r"\\.\pipe\rustnet";

const MAX_BLOB: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    TcpConnect { cookie: u64, dst: IpAddr, port: u16 },
    TcpListen { cookie: u64, port: u16 },
    TcpSend { cookie: u64, conn: u64, data: Vec<u8> },
    TcpClose { conn: u64 },
    UdpBind { cookie: u64, port: u16 },
    UdpSend { cookie: u64, bind: u64, dst: IpAddr, port: u16, data: Vec<u8> },
    UdpClose { bind: u64 },
    Unlisten { listener: u64 },
    IcmpEcho { cookie: u64, dst: IpAddr, payload: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMsg {
    Connected { cookie: u64, conn: u64 },
    Listening { cookie: u64, listener: u64 },
    Accepted { listener: u64, conn: u64, src: IpAddr, src_port: u16 },
    Data { conn: u64, bytes: Vec<u8> },
    UdpBound { cookie: u64, bind: u64, port: u16 },
    UdpDatagram { bind: u64, src: IpAddr, src_port: u16, bytes: Vec<u8> },
    IcmpReply { cookie: u64, src: IpAddr, rtt_ms: u32, payload: Vec<u8> },
    Closed { conn: u64, reason: String },
    Error { cookie: u64, message: String },
    Ack { cookie: u64, n: u32 },
    UdpError { bind: u64, message: String },
}

impl ClientMsg {
    pub fn frame(&self) -> Vec<u8> {
        frame(&self.encode())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::TcpConnect { cookie, dst, port } => {
                out.push(1);
                put_u64(&mut out, *cookie);
                put_ip(&mut out, *dst);
                put_u16(&mut out, *port);
            }
            Self::TcpListen { cookie, port } => {
                out.push(2);
                put_u64(&mut out, *cookie);
                put_u16(&mut out, *port);
            }
            Self::TcpSend { cookie, conn, data } => {
                out.push(3);
                put_u64(&mut out, *cookie);
                put_u64(&mut out, *conn);
                put_bytes(&mut out, data);
            }
            Self::TcpClose { conn } => {
                out.push(4);
                put_u64(&mut out, *conn);
            }
            Self::UdpBind { cookie, port } => {
                out.push(5);
                put_u64(&mut out, *cookie);
                put_u16(&mut out, *port);
            }
            Self::UdpSend { cookie, bind, dst, port, data } => {
                out.push(6);
                put_u64(&mut out, *cookie);
                put_u64(&mut out, *bind);
                put_ip(&mut out, *dst);
                put_u16(&mut out, *port);
                put_bytes(&mut out, data);
            }
            Self::UdpClose { bind } => {
                out.push(7);
                put_u64(&mut out, *bind);
            }
            Self::Unlisten { listener } => {
                out.push(8);
                put_u64(&mut out, *listener);
            }
            Self::IcmpEcho { cookie, dst, payload } => {
                out.push(9);
                put_u64(&mut out, *cookie);
                put_ip(&mut out, *dst);
                put_bytes(&mut out, payload);
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        let mut r = Reader::new(buf);
        let msg = match r.u8()? {
            1 => Self::TcpConnect { cookie: r.u64()?, dst: r.ip()?, port: r.u16()? },
            2 => Self::TcpListen { cookie: r.u64()?, port: r.u16()? },
            3 => Self::TcpSend { cookie: r.u64()?, conn: r.u64()?, data: r.bytes()? },
            4 => Self::TcpClose { conn: r.u64()? },
            5 => Self::UdpBind { cookie: r.u64()?, port: r.u16()? },
            6 => Self::UdpSend {
                cookie: r.u64()?,
                bind: r.u64()?,
                dst: r.ip()?,
                port: r.u16()?,
                data: r.bytes()?,
            },
            7 => Self::UdpClose { bind: r.u64()? },
            8 => Self::Unlisten { listener: r.u64()? },
            9 => Self::IcmpEcho { cookie: r.u64()?, dst: r.ip()?, payload: r.bytes()? },
            other => return Err(bad(format!("unknown client message {other}"))),
        };
        r.finish()?;
        Ok(msg)
    }
}

impl ServerMsg {
    pub fn frame(&self) -> Vec<u8> {
        frame(&self.encode())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Connected { cookie, conn } => {
                out.push(1);
                put_u64(&mut out, *cookie);
                put_u64(&mut out, *conn);
            }
            Self::Listening { cookie, listener } => {
                out.push(2);
                put_u64(&mut out, *cookie);
                put_u64(&mut out, *listener);
            }
            Self::Accepted { listener, conn, src, src_port } => {
                out.push(3);
                put_u64(&mut out, *listener);
                put_u64(&mut out, *conn);
                put_ip(&mut out, *src);
                put_u16(&mut out, *src_port);
            }
            Self::Data { conn, bytes } => {
                out.push(4);
                put_u64(&mut out, *conn);
                put_bytes(&mut out, bytes);
            }
            Self::UdpBound { cookie, bind, port } => {
                out.push(5);
                put_u64(&mut out, *cookie);
                put_u64(&mut out, *bind);
                put_u16(&mut out, *port);
            }
            Self::UdpDatagram { bind, src, src_port, bytes } => {
                out.push(6);
                put_u64(&mut out, *bind);
                put_ip(&mut out, *src);
                put_u16(&mut out, *src_port);
                put_bytes(&mut out, bytes);
            }
            Self::IcmpReply { cookie, src, rtt_ms, payload } => {
                out.push(7);
                put_u64(&mut out, *cookie);
                put_ip(&mut out, *src);
                put_u32(&mut out, *rtt_ms);
                put_bytes(&mut out, payload);
            }
            Self::Closed { conn, reason } => {
                out.push(8);
                put_u64(&mut out, *conn);
                put_bytes(&mut out, reason.as_bytes());
            }
            Self::Error { cookie, message } => {
                out.push(9);
                put_u64(&mut out, *cookie);
                put_bytes(&mut out, message.as_bytes());
            }
            Self::Ack { cookie, n } => {
                out.push(10);
                put_u64(&mut out, *cookie);
                put_u32(&mut out, *n);
            }
            Self::UdpError { bind, message } => {
                out.push(11);
                put_u64(&mut out, *bind);
                put_bytes(&mut out, message.as_bytes());
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        let mut r = Reader::new(buf);
        let msg = match r.u8()? {
            1 => Self::Connected { cookie: r.u64()?, conn: r.u64()? },
            2 => Self::Listening { cookie: r.u64()?, listener: r.u64()? },
            3 => Self::Accepted {
                listener: r.u64()?,
                conn: r.u64()?,
                src: r.ip()?,
                src_port: r.u16()?,
            },
            4 => Self::Data { conn: r.u64()?, bytes: r.bytes()? },
            5 => Self::UdpBound { cookie: r.u64()?, bind: r.u64()?, port: r.u16()? },
            6 => Self::UdpDatagram {
                bind: r.u64()?,
                src: r.ip()?,
                src_port: r.u16()?,
                bytes: r.bytes()?,
            },
            7 => Self::IcmpReply {
                cookie: r.u64()?,
                src: r.ip()?,
                rtt_ms: r.u32()?,
                payload: r.bytes()?,
            },
            8 => Self::Closed { conn: r.u64()?, reason: r.string()? },
            9 => Self::Error { cookie: r.u64()?, message: r.string()? },
            10 => Self::Ack { cookie: r.u64()?, n: r.u32()? },
            11 => Self::UdpError { bind: r.u64()?, message: r.string()? },
            other => return Err(bad(format!("unknown server message {other}"))),
        };
        r.finish()?;
        Ok(msg)
    }
}

pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

pub fn read_frame(read: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    read.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_BLOB + 64 {
        return Err(bad("frame is too large"));
    }
    let mut body = vec![0u8; len];
    read.read_exact(&mut body)?;
    Ok(body)
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    buf: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, i: 0 }
    }
    fn u8(&mut self) -> io::Result<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> io::Result<u32> {
        self.take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        self.take(8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn ip(&mut self) -> io::Result<IpAddr> {
        match self.u8()? {
            4 => self.take(4).map(|b| IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
            6 => self.take(16).map(|b| {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(b);
                IpAddr::V6(Ipv6Addr::from(octets))
            }),
            other => Err(bad(format!("unknown address family {other}"))),
        }
    }
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > MAX_BLOB {
            return Err(bad("blob is too large"));
        }
        Ok(self.take(len)?.to_vec())
    }
    fn string(&mut self) -> io::Result<String> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes).map_err(|_| bad("string is not utf-8"))
    }
    fn finish(&self) -> io::Result<()> {
        if self.i == self.buf.len() {
            Ok(())
        } else {
            Err(bad("trailing bytes"))
        }
    }
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.i + n > self.buf.len() {
            return Err(bad("truncated message"));
        }
        let start = self.i;
        self.i += n;
        Ok(&self.buf[start..self.i])
    }
}

fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn client_and_server_messages_roundtrip() {
        let client = ClientMsg::TcpSend {
            cookie: 4,
            conn: 9,
            data: b"ping".to_vec(),
        };
        let server = ServerMsg::IcmpReply {
            cookie: 4,
            src: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            rtt_ms: 12,
            payload: b"abc".to_vec(),
        };
        let v6 = ClientMsg::TcpConnect {
            cookie: 8,
            dst: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x200, 0, 0, 0, 0, 0, 2)),
            port: 443,
        };
        assert_eq!(ClientMsg::decode(&client.encode()).unwrap(), client);
        assert_eq!(ServerMsg::decode(&server.encode()).unwrap(), server);
        assert_eq!(ClientMsg::decode(&v6.encode()).unwrap(), v6);
        let mut cursor = Cursor::new(client.frame());
        let body = read_frame(&mut cursor).unwrap();
        assert_eq!(ClientMsg::decode(&body).unwrap(), client);
    }
}
