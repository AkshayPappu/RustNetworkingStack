//! Socket table. One thread owns a [`Stack`]. It demultiplexes IPv4 and IPv6
//! packets into ICMP, UDP, and TCP, and it is the only place protocol state changes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::icmp;
use crate::icmpv6;
use crate::ipv4::{self, Ipv4Header, Ipv4Params, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::ipv6::{self, PROTO_ICMPV6};
use crate::phy::PacketIo;
use crate::tcp::{self, OpenParams, OutSeg, Tcb, TcpSegment, TcpState};
use crate::udp;

const SEND_CAP_PORTS_START: u16 = 49152;

#[derive(Debug)]
pub enum StackError {
    Truncated,
    BadChecksum,
    BadHeader,
    NoSocket,
    Closed,
    Eof,
    Reset(String),
    TooBig,
    Io(String),
}

impl std::fmt::Display for StackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated packet"),
            Self::BadChecksum => write!(f, "bad checksum"),
            Self::BadHeader => write!(f, "bad header"),
            Self::NoSocket => write!(f, "no such socket"),
            Self::Closed => write!(f, "socket is closed"),
            Self::Eof => write!(f, "end of stream"),
            Self::Reset(reason) => write!(f, "connection reset: {reason}"),
            Self::TooBig => write!(f, "packet exceeds the MTU"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for StackError {}

#[derive(Debug, Clone)]
pub struct StackConfig {
    pub local_ip: Ipv4Addr,
    pub local_ipv6: Option<Ipv6Addr>,
    pub mtu: usize,
    pub recv_capacity: usize,
    pub rto_ms: u64,
    pub max_retries: u32,
    pub timewait_ms: u64,
}

impl StackConfig {
    pub fn new(local_ip: Ipv4Addr) -> Self {
        Self {
            local_ip,
            local_ipv6: None,
            mtu: 1280,
            recv_capacity: 16_384,
            rto_ms: 1_000,
            max_retries: 5,
            timewait_ms: 2_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackEvent {
    Connected { conn: u64 },
    Accepted { listener: u64, conn: u64, src: IpAddr, src_port: u16 },
    Reset { conn: u64, reason: String },
    /// ICMP said a UDP datagram could not be delivered.
    UdpUnreachable { bind: u64, host: IpAddr, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpReply {
    pub id: u16,
    pub seq: u16,
    pub src: IpAddr,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src: IpAddr,
    pub src_port: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recv {
    /// `n` bytes were copied into the caller buffer.
    Data(usize),
    /// The peer finished the byte stream.
    Eof,
    /// No bytes are waiting.
    Empty,
    /// The TCB is gone or was reset.
    Gone,
}

#[derive(Debug, Default, Clone)]
pub struct Counters {
    pub rx: u64,
    pub tx: u64,
    pub rx_drop: u64,
}

struct Listener {
    id: u64,
}

struct UdpSocket {
    port: u16,
    queue: VecDeque<UdpDatagram>,
}

/// Userspace endpoint bound to `config.local_ip`.
pub struct Stack<P: PacketIo> {
    phy: P,
    config: StackConfig,
    now: u64,
    ip_id: u16,
    isn: u32,
    next_id: u64,
    next_port: u16,
    tcp: HashMap<u64, Tcb>,
    /// (remote ip, remote port, local port) -> connection id.
    tcp_index: HashMap<(IpAddr, u16, u16), u64>,
    listeners: HashMap<u16, Listener>,
    listener_by_id: HashMap<u64, u16>,
    udp: HashMap<u64, UdpSocket>,
    udp_by_port: HashMap<u16, u64>,
    icmp_pending: HashSet<(u16, u16)>,
    icmp_replies: VecDeque<IcmpReply>,
    events: VecDeque<StackEvent>,
    told_established: HashSet<u64>,
    told_reset: HashSet<u64>,
    rst_sent: HashSet<u64>,
    pub counters: Counters,
}

impl<P: PacketIo> Stack<P> {
    pub fn new(phy: P, config: StackConfig) -> Self {
        let isn = u32::from_be_bytes(config.local_ip.octets()).wrapping_mul(0x9e37_79b1);
        Self {
            phy,
            config,
            now: 0,
            ip_id: 1,
            isn,
            next_id: 1,
            next_port: SEND_CAP_PORTS_START,
            tcp: HashMap::new(),
            tcp_index: HashMap::new(),
            listeners: HashMap::new(),
            listener_by_id: HashMap::new(),
            udp: HashMap::new(),
            udp_by_port: HashMap::new(),
            icmp_pending: HashSet::new(),
            icmp_replies: VecDeque::new(),
            events: VecDeque::new(),
            told_established: HashSet::new(),
            told_reset: HashSet::new(),
            rst_sent: HashSet::new(),
            counters: Counters::default(),
        }
    }

    pub fn phy_mut(&mut self) -> &mut P {
        &mut self.phy
    }

    pub fn set_now(&mut self, now_ms: u64) {
        self.now = now_ms;
    }

    pub fn local_ip(&self) -> Ipv4Addr {
        self.config.local_ip
    }

    pub fn poll(&mut self, now_ms: u64) -> Result<(), StackError> {
        self.now = now_ms;
        loop {
            match self.phy.try_recv()? {
                Some(packet) => self.input_packet(&packet),
                None => break,
            }
        }
        self.flush_tcp()?;
        self.note_all();
        self.reap();
        Ok(())
    }

    pub fn drain_events(&mut self) -> Vec<StackEvent> {
        self.events.drain(..).collect()
    }

    pub fn take_icmp_replies(&mut self) -> Vec<IcmpReply> {
        self.icmp_replies.drain(..).collect()
    }

    pub fn icmp_echo(&mut self, dst: impl Into<IpAddr>, id: u16, seq: u16, payload: &[u8]) -> Result<(), StackError> {
        let dst = dst.into();
        match dst {
            IpAddr::V4(_) => {
                let message = icmp::build_echo(false, id, seq, payload);
                self.send_ip(dst, PROTO_ICMP, &message)?;
            }
            IpAddr::V6(dst_v6) => {
                let src = self.config.local_ipv6.ok_or(StackError::NoSocket)?;
                let message = icmpv6::build_echo(false, id, seq, payload, src, dst_v6);
                self.send_ip(dst, PROTO_ICMPV6, &message)?;
            }
        }
        self.icmp_pending.insert((id, seq));
        Ok(())
    }

    pub fn udp_bind(&mut self, mut port: u16) -> Result<u64, StackError> {
        if port == 0 {
            port = self.alloc_port()?;
        } else if self.port_in_use(port) {
            return Err(StackError::NoSocket);
        }
        let id = self.alloc_id();
        self.udp.insert(id, UdpSocket { port, queue: VecDeque::new() });
        self.udp_by_port.insert(port, id);
        Ok(id)
    }

    pub fn udp_port(&self, id: u64) -> Result<u16, StackError> {
        self.udp.get(&id).map(|s| s.port).ok_or(StackError::NoSocket)
    }

    pub fn udp_close(&mut self, id: u64) -> Result<(), StackError> {
        let sock = self.udp.remove(&id).ok_or(StackError::NoSocket)?;
        self.udp_by_port.remove(&sock.port);
        Ok(())
    }

    pub fn udp_send(&mut self, id: u64, dst: impl Into<IpAddr>, dst_port: u16, data: &[u8]) -> Result<(), StackError> {
        let dst = dst.into();
        let src_port = self.udp.get(&id).ok_or(StackError::NoSocket)?.port;
        let src = self.local_for(dst)?;
        let overhead = if dst.is_ipv6() { 48 } else { 28 };
        if overhead + data.len() > self.config.mtu {
            return Err(StackError::TooBig);
        }
        let segment = udp::build(src_port, dst_port, data, src, dst)?;
        self.send_ip(dst, PROTO_UDP, &segment)
    }

    pub fn udp_recv(&mut self, id: u64) -> Result<Option<UdpDatagram>, StackError> {
        let sock = self.udp.get_mut(&id).ok_or(StackError::NoSocket)?;
        Ok(sock.queue.pop_front())
    }

    pub fn tcp_connect(&mut self, dst: impl Into<IpAddr>, port: u16) -> Result<u64, StackError> {
        let dst = dst.into();
        let local_port = self.alloc_port()?;
        let id = self.alloc_id();
        let (tcb, syn) = Tcb::active(self.open_params(local_port, dst, port, None));
        self.tcp_index.insert((dst, port, local_port), id);
        self.tcp.insert(id, tcb);
        self.transmit(id, syn)?;
        Ok(id)
    }

    pub fn tcp_listen(&mut self, port: u16) -> Result<u64, StackError> {
        if port == 0 || self.port_in_use(port) {
            return Err(StackError::NoSocket);
        }
        let id = self.alloc_id();
        self.listeners.insert(port, Listener { id });
        self.listener_by_id.insert(id, port);
        Ok(id)
    }

    pub fn tcp_unlisten(&mut self, id: u64) -> Result<(), StackError> {
        let port = self.listener_by_id.remove(&id).ok_or(StackError::NoSocket)?;
        self.listeners.remove(&port);
        let children: Vec<u64> = self
            .tcp
            .iter()
            .filter(|(_, tcb)| tcb.listener_id == Some(id) && tcb.state == TcpState::SynReceived)
            .map(|(id, _)| *id)
            .collect();
        for child in children {
            if let Some(tcb) = self.tcp.get_mut(&child) {
                tcb.abort();
            }
        }
        Ok(())
    }

    pub fn tcp_send(&mut self, id: u64, data: &[u8]) -> Result<usize, StackError> {
        self.tcp.get_mut(&id).ok_or(StackError::NoSocket)?.enqueue(data)
    }

    pub fn tcp_close(&mut self, id: u64) -> Result<(), StackError> {
        self.tcp.get_mut(&id).ok_or(StackError::NoSocket)?.close_graceful();
        Ok(())
    }

    pub fn tcp_abort(&mut self, id: u64) -> Result<(), StackError> {
        self.tcp.get_mut(&id).ok_or(StackError::NoSocket)?.abort();
        Ok(())
    }

    pub fn tcp_recv(&mut self, id: u64, buf: &mut [u8]) -> Result<Recv, StackError> {
        let tcb = self.tcp.get_mut(&id).ok_or(StackError::NoSocket)?;
        match tcb.read(buf) {
            Ok(0) => Ok(Recv::Empty),
            Ok(n) => Ok(Recv::Data(n)),
            Err(StackError::Eof) => Ok(Recv::Eof),
            Err(StackError::Reset(_)) | Err(StackError::Closed) => Ok(Recv::Gone),
            Err(other) => Err(other),
        }
    }

    pub fn tcp_state(&self, id: u64) -> Option<TcpState> {
        self.tcp.get(&id).map(|tcb| tcb.state)
    }

    fn mss_for(&self, remote: IpAddr) -> u16 {
        let overhead = if remote.is_ipv6() { 60 } else { 40 };
        self.config.mtu.saturating_sub(overhead).clamp(1, 65_535) as u16
    }

    fn local_for(&self, dst: IpAddr) -> Result<IpAddr, StackError> {
        match dst {
            IpAddr::V4(_) => Ok(IpAddr::V4(self.config.local_ip)),
            IpAddr::V6(_) => self.config.local_ipv6.map(IpAddr::V6).ok_or(StackError::NoSocket),
        }
    }

    fn open_params(&mut self, local_port: u16, remote_ip: impl Into<IpAddr>, remote_port: u16, listener_id: Option<u64>) -> OpenParams {
        let remote_ip = remote_ip.into();
        let our_mss = self.mss_for(remote_ip);
        OpenParams {
            local_port,
            remote_ip,
            remote_port,
            listener_id,
            iss: self.iss_next(),
            our_mss,
            recv_cap: self.config.recv_capacity.min(65_535),
            rto_ms: self.config.rto_ms,
            max_retries: self.config.max_retries,
            timewait_ms: self.config.timewait_ms,
            now: self.now,
        }
    }

    fn input_packet(&mut self, raw: &[u8]) {
        self.counters.rx += 1;
        if raw.first().copied().unwrap_or(0) >> 4 == 6 {
            self.input_ipv6(raw);
            return;
        }
        let packet = match ipv4::parse(raw) {
            Ok(packet) => packet,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        if packet.header.dst != self.config.local_ip {
            self.counters.rx_drop += 1;
            return;
        }
        if packet.header.mf || packet.header.fragment_offset != 0 {
            self.counters.rx_drop += 1;
            return;
        }
        match packet.header.protocol {
            PROTO_ICMP => self.input_icmp(&packet.header, &packet.payload),
            PROTO_UDP => self.input_udp(raw, &packet.header, &packet.payload),
            PROTO_TCP => self.input_tcp(&packet.header, &packet.payload),
            _ => self.counters.rx_drop += 1,
        }
    }

    fn input_ipv6(&mut self, raw: &[u8]) {
        let packet = match ipv6::parse(raw) {
            Ok(packet) => packet,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        let Some(local) = self.config.local_ipv6 else {
            self.counters.rx_drop += 1;
            return;
        };
        let unicast = packet.header.dst == local;
        let solicit = packet.header.dst == ipv6::solicited_node(local);
        if !unicast && !solicit {
            self.counters.rx_drop += 1;
            return;
        }
        match packet.header.next_header {
            PROTO_ICMPV6 => self.input_icmpv6(local, &packet.header, &packet.payload),
            PROTO_UDP if unicast => self.input_udp6(&packet.header, &packet.payload),
            PROTO_TCP if unicast => self.input_tcp6(&packet.header, &packet.payload),
            _ => self.counters.rx_drop += 1,
        }
    }

    fn input_icmpv6(&mut self, local: Ipv6Addr, ip: &ipv6::Ipv6Header, payload: &[u8]) {
        let message = match icmpv6::parse(payload, ip.src, ip.dst) {
            Ok(message) => message,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        match message.icmp_type {
            icmpv6::ECHO_REQUEST if ip.dst == local => {
                let reply = icmpv6::build_echo(true, message.id, message.seq, &message.rest, local, ip.src);
                let _ = self.send_ip(ip.src, PROTO_ICMPV6, &reply);
            }
            icmpv6::ECHO_REPLY if ip.dst == local => {
                if self.icmp_pending.remove(&(message.id, message.seq)) {
                    self.icmp_replies.push_back(IcmpReply {
                        id: message.id,
                        seq: message.seq,
                        src: IpAddr::V6(ip.src),
                        payload: message.rest,
                    });
                }
            }
            icmpv6::NEIGHBOR_SOLICIT if ip.hop_limit == 255 && message.target == Some(local) => {
                let advert = icmpv6::build_neighbor_advert(local, ip.src, local);
                let _ = self.send_ip_hop(IpAddr::V6(ip.src), PROTO_ICMPV6, &advert, 255);
            }
            _ => {}
        }
    }

    fn input_udp6(&mut self, ip: &ipv6::Ipv6Header, payload: &[u8]) {
        let datagram = match udp::parse(payload, ip.src, ip.dst) {
            Ok(datagram) => datagram,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        if let Some(id) = self.udp_by_port.get(&datagram.dst_port).copied() {
            if let Some(sock) = self.udp.get_mut(&id) {
                if sock.queue.len() < 64 {
                    sock.queue.push_back(UdpDatagram {
                        src: IpAddr::V6(ip.src),
                        src_port: datagram.src_port,
                        data: datagram.payload,
                    });
                }
            }
        } else {
            self.counters.rx_drop += 1;
        }
    }

    fn input_tcp6(&mut self, ip: &ipv6::Ipv6Header, payload: &[u8]) {
        let seg = match tcp::parse(payload, ip.src, ip.dst) {
            Ok(seg) => seg,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        let key = (IpAddr::V6(ip.src), seg.src_port, seg.dst_port);
        if let Some(id) = self.tcp_index.get(&key).copied() {
            if let Some(tcb) = self.tcp.get_mut(&id) {
                tcb.input(&seg, self.now);
            }
            return;
        }
        if seg.flags & tcp::SYN != 0 && seg.flags & tcp::ACK == 0 {
            if let Some(listener) = self.listeners.get(&seg.dst_port).map(|l| l.id) {
                self.accept_syn(listener, IpAddr::V6(ip.src), &seg);
                return;
            }
        }
        if seg.flags & tcp::RST != 0 {
            return;
        }
        let (seq, ack, flags) = if seg.flags & tcp::ACK != 0 {
            (seg.ack, 0, tcp::RST)
        } else {
            (0, seg.seq.wrapping_add(seg.seq_len()), tcp::RST | tcp::ACK)
        };
        let bytes = tcp::build(seg.dst_port, seg.src_port, seq, ack, flags, 0, None, &[], ip.dst, ip.src);
        let _ = self.send_ip(ip.src, PROTO_TCP, &bytes);
    }

    fn input_icmp(&mut self, ip: &Ipv4Header, payload: &[u8]) {
        let message = match icmp::parse(payload) {
            Ok(message) => message,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        match message.icmp_type {
            icmp::ECHO_REQUEST => {
                let reply = icmp::build_echo(true, message.id, message.seq, &message.rest);
                let _ = self.send_ip(ip.src, PROTO_ICMP, &reply);
            }
            icmp::ECHO_REPLY => {
                if self.icmp_pending.remove(&(message.id, message.seq)) {
                    self.icmp_replies.push_back(IcmpReply {
                        id: message.id,
                        seq: message.seq,
                        src: IpAddr::V4(ip.src),
                        payload: message.rest,
                    });
                }
            }
            icmp::DEST_UNREACHABLE => self.input_unreachable(&message.rest),
            _ => {}
        }
    }

    fn input_unreachable(&mut self, quoted: &[u8]) {
        let Ok(header) = ipv4::parse_header(quoted) else {
            return;
        };
        if quoted.len() < header.header_len + 4 {
            return;
        }
        let transport = &quoted[header.header_len..];
        if transport.len() < 4 {
            return;
        }
        let src_port = u16::from_be_bytes([transport[0], transport[1]]);
        let dst_port = u16::from_be_bytes([transport[2], transport[3]]);
        // The quoted packet was one we sent: its source is our address.
        if header.protocol == PROTO_UDP {
            if let Some(id) = self.udp_by_port.get(&src_port).copied() {
                self.events.push_back(StackEvent::UdpUnreachable {
                    bind: id,
                    host: IpAddr::V4(header.dst),
                    port: dst_port,
                });
            }
            return;
        }
        if header.protocol == PROTO_TCP {
            let key = (IpAddr::V4(header.dst), dst_port, src_port);
            if let Some(id) = self.tcp_index.get(&key).copied() {
                if let Some(tcb) = self.tcp.get_mut(&id) {
                    tcb.abort();
                    if let Some(reason) = tcb.reset_reason.as_mut() {
                        *reason = "destination unreachable".into();
                    }
                }
            }
        }
    }

    fn input_udp(&mut self, raw: &[u8], ip: &Ipv4Header, payload: &[u8]) {
        let datagram = match udp::parse(payload, ip.src, ip.dst) {
            Ok(datagram) => datagram,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        if let Some(id) = self.udp_by_port.get(&datagram.dst_port).copied() {
            if let Some(sock) = self.udp.get_mut(&id) {
                if sock.queue.len() < 64 {
                    sock.queue.push_back(UdpDatagram {
                        src: IpAddr::V4(ip.src),
                        src_port: datagram.src_port,
                        data: datagram.payload,
                    });
                }
            }
            return;
        }
        let quote_len = (ip.header_len + 8).min(raw.len());
        let unreachable = icmp::build_port_unreachable(&raw[..quote_len]);
        let _ = self.send_ip(ip.src, PROTO_ICMP, &unreachable);
    }

    fn input_tcp(&mut self, ip: &Ipv4Header, payload: &[u8]) {
        let seg = match tcp::parse(payload, ip.src, ip.dst) {
            Ok(seg) => seg,
            Err(_) => {
                self.counters.rx_drop += 1;
                return;
            }
        };
        let key = (IpAddr::V4(ip.src), seg.src_port, seg.dst_port);
        if let Some(id) = self.tcp_index.get(&key).copied() {
            if let Some(tcb) = self.tcp.get_mut(&id) {
                tcb.input(&seg, self.now);
            }
            return;
        }
        if seg.flags & tcp::SYN != 0 && seg.flags & tcp::ACK == 0 {
            if let Some(listener) = self.listeners.get(&seg.dst_port).map(|l| l.id) {
                self.accept_syn(listener, ip.src, &seg);
                return;
            }
        }
        self.reject_tcp(ip, &seg);
    }

    fn accept_syn(&mut self, listener_id: u64, remote: impl Into<IpAddr>, seg: &TcpSegment) {
        let remote = remote.into();
        let half_open = self
            .tcp
            .values()
            .filter(|tcb| tcb.listener_id == Some(listener_id) && tcb.state == TcpState::SynReceived)
            .count();
        if half_open >= 32 {
            return;
        }
        let local_port = seg.dst_port;
        let id = self.alloc_id();
        let (tcb, synack) = Tcb::passive(self.open_params(local_port, remote, seg.src_port, Some(listener_id)), seg);
        self.tcp_index.insert((remote, seg.src_port, local_port), id);
        self.tcp.insert(id, tcb);
        let _ = self.transmit(id, synack);
    }

    fn reject_tcp(&mut self, ip: &Ipv4Header, seg: &TcpSegment) {
        if seg.flags & tcp::RST != 0 {
            return;
        }
        let (seq, ack, flags) = if seg.flags & tcp::ACK != 0 {
            (seg.ack, 0, tcp::RST)
        } else {
            (0, seg.seq.wrapping_add(seg.seq_len()), tcp::RST | tcp::ACK)
        };
        let bytes = tcp::build(
            seg.dst_port,
            seg.src_port,
            seq,
            ack,
            flags,
            0,
            None,
            &[],
            self.config.local_ip,
            ip.src,
        );
        let _ = self.send_ip(ip.src, PROTO_TCP, &bytes);
    }

    fn flush_tcp(&mut self) -> Result<(), StackError> {
        let ids: Vec<u64> = self.tcp.keys().copied().collect();
        for id in ids {
            let segs = match self.tcp.get_mut(&id) {
                Some(tcb) => tcb.collect_output(self.now),
                None => continue,
            };
            for seg in segs {
                self.transmit(id, seg)?;
            }
        }
        Ok(())
    }

    fn note_all(&mut self) {
        let ids: Vec<u64> = self.tcp.keys().copied().collect();
        for id in ids {
            let (established, passive, listener, remote_ip, remote_port, reset, remote_reset) = {
                let Some(tcb) = self.tcp.get(&id) else { continue };
                (
                    tcb.established_flag,
                    tcb.listener_id.is_some(),
                    tcb.listener_id,
                    tcb.remote_ip,
                    tcb.remote_port,
                    tcb.reset_reason.clone(),
                    tcb.remote_reset,
                )
            };
            if established && self.told_established.insert(id) {
                if passive {
                    self.events.push_back(StackEvent::Accepted {
                        listener: listener.unwrap_or(0),
                        conn: id,
                        src: remote_ip,
                        src_port: remote_port,
                    });
                } else {
                    self.events.push_back(StackEvent::Connected { conn: id });
                }
            }
            if let Some(reason) = reset {
                if self.told_reset.insert(id) {
                    if !remote_reset && self.rst_sent.insert(id) {
                        if let Some(tcb) = self.tcp.get(&id) {
                            let seg = tcb.rst_segment();
                            let _ = self.transmit(id, seg);
                        }
                    }
                    self.events.push_back(StackEvent::Reset { conn: id, reason });
                }
            }
        }
    }

    fn reap(&mut self) {
        let told = self.told_reset.clone();
        let drop_ids: Vec<u64> = self
            .tcp
            .iter()
            .filter(|(id, tcb)| {
                if tcb.reset_reason.is_some() {
                    return told.contains(id);
                }
                tcb.state == TcpState::Closed
                    && tcb.fully_closed
                    && tcb.recv_is_empty()
                    && (!tcb.fin_received || tcb.eof_delivered)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in drop_ids {
            self.remove_tcp(id);
        }
    }

    fn remove_tcp(&mut self, id: u64) {
        if let Some(tcb) = self.tcp.remove(&id) {
            self.tcp_index.remove(&(tcb.remote_ip, tcb.remote_port, tcb.local_port));
        }
        self.told_established.remove(&id);
        self.told_reset.remove(&id);
        self.rst_sent.remove(&id);
    }

    fn transmit(&mut self, id: u64, seg: OutSeg) -> Result<(), StackError> {
        let (src_port, dst_port, dst) = {
            let tcb = self.tcp.get(&id).ok_or(StackError::NoSocket)?;
            (tcb.local_port, tcb.remote_port, tcb.remote_ip)
        };
        let src = self.local_for(dst)?;
        let bytes = tcp::build(
            src_port,
            dst_port,
            seg.seq,
            seg.ack,
            seg.flags,
            seg.window,
            seg.mss,
            &seg.payload,
            src,
            dst,
        );
        self.send_ip(dst, PROTO_TCP, &bytes)
    }

    fn send_ip(&mut self, dst: impl Into<IpAddr>, protocol: u8, payload: &[u8]) -> Result<(), StackError> {
        self.send_ip_hop(dst.into(), protocol, payload, 64)
    }

    fn send_ip_hop(&mut self, dst: IpAddr, protocol: u8, payload: &[u8], hop: u8) -> Result<(), StackError> {
        let packet = match dst {
            IpAddr::V4(dst) => {
                if ipv4::HEADER_LEN + payload.len() > self.config.mtu {
                    return Err(StackError::TooBig);
                }
                let packet = ipv4::build(Ipv4Params {
                    identification: self.ip_id,
                    ttl: hop,
                    protocol,
                    src: self.config.local_ip,
                    dst,
                    df: true,
                    payload,
                })?;
                self.ip_id = self.ip_id.wrapping_add(1);
                packet
            }
            IpAddr::V6(dst) => {
                let src = self.config.local_ipv6.ok_or(StackError::NoSocket)?;
                if ipv6::HEADER_LEN + payload.len() > self.config.mtu {
                    return Err(StackError::TooBig);
                }
                ipv6::build(src, dst, protocol, hop, payload)?
            }
        };
        self.counters.tx += 1;
        self.phy.send(&packet)
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_port(&mut self) -> Result<u16, StackError> {
        for _ in 0..16_384 {
            let port = self.next_port;
            self.next_port = if self.next_port == u16::MAX { SEND_CAP_PORTS_START } else { self.next_port + 1 };
            if !self.port_in_use(port) {
                return Ok(port);
            }
        }
        Err(StackError::NoSocket)
    }

    fn port_in_use(&self, port: u16) -> bool {
        self.listeners.contains_key(&port)
            || self.udp_by_port.contains_key(&port)
            || self.tcp.values().any(|tcb| tcb.local_port == port)
    }

    fn iss_next(&mut self) -> u32 {
        self.isn = self.isn.wrapping_add(64_001).wrapping_add(self.now as u32);
        self.isn
    }
}

