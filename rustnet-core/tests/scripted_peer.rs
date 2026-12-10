//! A scripted peer speaks just enough ICMP, UDP, and TCP to exercise the stack
//! without sharing its state machine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustnet_core::icmp::{self, IcmpMessage};
use rustnet_core::icmpv6;
use rustnet_core::ipv4::{self, Ipv4Packet, Ipv4Params, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use rustnet_core::ipv6::{self, PROTO_ICMPV6};
use rustnet_core::phy::{ChannelPhy, PacketIo};
use rustnet_core::tcp::{self, ACK, FIN, PSH, SYN};
use rustnet_core::udp;
use rustnet_core::{Recv, Stack, StackConfig, StackEvent};

fn config(ip: Ipv4Addr) -> StackConfig {
    let mut config = StackConfig::new(ip);
    config.rto_ms = 100;
    config.max_retries = 4;
    config.timewait_ms = 200;
    config
}

fn recv(phy: &mut ChannelPhy) -> Ipv4Packet {
    let bytes = phy.try_recv().unwrap().expect("peer expected a packet");
    ipv4::parse(&bytes).expect("peer received a valid IPv4 packet")
}

fn send_ip(phy: &mut ChannelPhy, src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) {
    let packet = ipv4::build(Ipv4Params {
        identification: 1,
        ttl: 64,
        protocol,
        src,
        dst,
        df: true,
        payload,
    })
    .unwrap();
    phy.send(&packet).unwrap();
}

fn send_tcp(
    phy: &mut ChannelPhy,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: Option<u16>,
    payload: &[u8],
) {
    let segment = tcp::build(src_port, dst_port, seq, ack, flags, 65535, mss, payload, src, dst);
    send_ip(phy, src, dst, PROTO_TCP, &segment);
}

#[test]
fn ping_and_echo_reply() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));

    stack.icmp_echo(peer_ip, 7, 1, b"abc").unwrap();
    let request = recv(&mut peer);
    assert_eq!(request.header.protocol, PROTO_ICMP);
    let message = icmp::parse(&request.payload).unwrap();
    assert_eq!(message.icmp_type, icmp::ECHO_REQUEST);
    assert_eq!(message.rest, b"abc");

    send_ip(&mut peer, peer_ip, stack_ip, PROTO_ICMP, &icmp::build_echo(true, 7, 1, b"abc"));
    stack.poll(1).unwrap();
    let replies = stack.take_icmp_replies();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].src, IpAddr::V4(peer_ip));
    assert_eq!(replies[0].payload, b"abc");
}

#[test]
fn stack_answers_echo_request() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));

    send_ip(&mut peer, peer_ip, stack_ip, PROTO_ICMP, &icmp::build_echo(false, 9, 3, b"xyz"));
    stack.poll(1).unwrap();
    let reply = recv(&mut peer);
    let message = icmp::parse(&reply.payload).unwrap();
    assert_eq!(
        message,
        IcmpMessage {
            icmp_type: icmp::ECHO_REPLY,
            code: 0,
            id: 9,
            seq: 3,
            rest: b"xyz".to_vec(),
        }
    );
}

#[test]
fn udp_reflect_and_port_unreachable() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));

    let id = stack.udp_bind(0).unwrap();
    let local = stack.udp_port(id).unwrap();
    stack.udp_send(id, peer_ip, 9, b"hi").unwrap();
    let sent = recv(&mut peer);
    let datagram = udp::parse(&sent.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(datagram.dst_port, 9);
    assert_eq!(datagram.payload, b"hi");

    let reply = udp::build(9, local, b"echo-hi", peer_ip, stack_ip).unwrap();
    send_ip(&mut peer, peer_ip, stack_ip, PROTO_UDP, &reply);
    stack.poll(1).unwrap();
    let got = stack.udp_recv(id).unwrap().unwrap();
    assert_eq!(got.src, IpAddr::V4(peer_ip));
    assert_eq!(got.src_port, 9);
    assert_eq!(got.data, b"echo-hi");

    let closed = udp::build(9, 1, b"nope", peer_ip, stack_ip).unwrap();
    send_ip(&mut peer, peer_ip, stack_ip, PROTO_UDP, &closed);
    stack.poll(2).unwrap();
    let unreach = recv(&mut peer);
    assert_eq!(unreach.header.protocol, PROTO_ICMP);
    let message = icmp::parse(&unreach.payload).unwrap();
    assert_eq!(message.icmp_type, icmp::DEST_UNREACHABLE);
    assert_eq!(message.code, icmp::PORT_UNREACHABLE);
}

#[test]
fn udp_carries_a_dns_answer() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(1, 1, 1, 1);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));

    let id = stack.udp_bind(0).unwrap();
    let local = stack.udp_port(id).unwrap();
    stack.udp_send(id, peer_ip, 53, b"query").unwrap();
    let sent = recv(&mut peer);
    let datagram = udp::parse(&sent.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(datagram.dst_port, 53);

    let answer = [
        0x12u8, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a', b'm', b'p',
        b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
    ];
    let reply = udp::build(53, local, &answer, peer_ip, stack_ip).unwrap();
    send_ip(&mut peer, peer_ip, stack_ip, PROTO_UDP, &reply);
    stack.poll(1).unwrap();
    let got = stack.udp_recv(id).unwrap().unwrap();
    assert_eq!(got.data, answer);
}

#[test]
fn tcp_handshake_data_and_fin() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));

    let conn = stack.tcp_connect(peer_ip, 80).unwrap();
    let syn_ip = recv(&mut peer);
    let syn = tcp::parse(&syn_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(syn.flags & SYN, SYN);
    assert!(syn.mss.is_some());
    let client_port = syn.src_port;
    let client_iss = syn.seq;
    let peer_iss = 1_000u32;

    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        client_port,
        peer_iss,
        client_iss.wrapping_add(1),
        SYN | ACK,
        Some(1_200),
        &[],
    );
    stack.poll(10).unwrap();
    assert!(stack.drain_events().iter().any(|event| matches!(
        event,
        StackEvent::Connected { conn: id } if *id == conn
    )));

    let ack_ip = recv(&mut peer);
    let ack = tcp::parse(&ack_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(ack.flags & ACK, ACK);
    assert_eq!(ack.ack, peer_iss.wrapping_add(1));
    assert!(ack.payload.is_empty());

    stack.tcp_send(conn, b"ping").unwrap();
    stack.poll(20).unwrap();
    let data_ip = recv(&mut peer);
    let data = tcp::parse(&data_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(data.payload, b"ping");

    let pong_seq = peer_iss.wrapping_add(1);
    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        client_port,
        pong_seq,
        data.seq.wrapping_add(4),
        ACK | PSH,
        None,
        b"pong",
    );
    stack.poll(30).unwrap();
    let mut buf = [0u8; 16];
    match stack.tcp_recv(conn, &mut buf).unwrap() {
        Recv::Data(n) => assert_eq!(&buf[..n], b"pong"),
        other => panic!("expected pong, got {other:?}"),
    }
    // The stack ACKs pong during poll. Drop that acknowledgement.
    while peer.try_recv().unwrap().is_some() {}

    let fin_seq = pong_seq.wrapping_add(4);
    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        client_port,
        fin_seq,
        data.seq.wrapping_add(4),
        FIN | ACK,
        None,
        &[],
    );
    stack.poll(40).unwrap();
    assert_eq!(stack.tcp_recv(conn, &mut buf).unwrap(), Recv::Eof);
    while peer.try_recv().unwrap().is_some() {}

    stack.tcp_close(conn).unwrap();
    stack.poll(50).unwrap();
    let fin_ip = recv(&mut peer);
    let fin = tcp::parse(&fin_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(fin.flags & FIN, FIN);
    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        client_port,
        fin_seq.wrapping_add(1),
        fin.seq.wrapping_add(1),
        ACK,
        None,
        &[],
    );
    stack.poll(60).unwrap();
    assert!(stack.tcp_state(conn).is_none() || stack.tcp_state(conn) == Some(rustnet_core::tcp::TcpState::Closed));
}

#[test]
fn tcp_accepts_a_connection() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));
    let listener = stack.tcp_listen(80).unwrap();

    send_tcp(&mut peer, peer_ip, stack_ip, 40_000, 80, 500, 0, SYN, Some(1_000), &[]);
    stack.poll(10).unwrap();
    let synack_ip = recv(&mut peer);
    let synack = tcp::parse(&synack_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(synack.flags & (SYN | ACK), SYN | ACK);
    assert_eq!(synack.ack, 501);
    assert!(synack.mss.is_some());

    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        40_000,
        80,
        501,
        synack.seq.wrapping_add(1),
        ACK | PSH,
        None,
        b"hi",
    );
    stack.poll(20).unwrap();
    let conn = stack.drain_events().into_iter().find_map(|event| match event {
        StackEvent::Accepted { listener: id, conn, src, src_port } if id == listener && src == peer_ip && src_port == 40_000 => {
            Some(conn)
        }
        _ => None,
    });
    let conn = conn.expect("listener accepted the handshake");
    while peer.try_recv().unwrap().is_some() {}

    let mut buf = [0u8; 8];
    match stack.tcp_recv(conn, &mut buf).unwrap() {
        Recv::Data(n) => assert_eq!(&buf[..n], b"hi"),
        other => panic!("expected hi, got {other:?}"),
    }
    stack.tcp_send(conn, b"yo").unwrap();
    stack.poll(30).unwrap();
    let reply = recv(&mut peer);
    let reply_seg = tcp::parse(&reply.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(reply_seg.payload, b"yo");
}

#[test]
fn tcp_retransmits_syn() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));
    stack.tcp_connect(peer_ip, 80).unwrap();
    let first = recv(&mut peer);
    let first_seg = tcp::parse(&first.payload, stack_ip, peer_ip).unwrap();
    stack.poll(50).unwrap();
    assert!(peer.try_recv().unwrap().is_none());
    stack.poll(100).unwrap();
    let second = recv(&mut peer);
    let second_seg = tcp::parse(&second.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(second_seg.flags & SYN, SYN);
    assert_eq!(second_seg.seq, first_seg.seq);
}

#[test]
fn tcp_reorders_segments() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));
    let conn = stack.tcp_connect(peer_ip, 80).unwrap();
    let syn_ip = recv(&mut peer);
    let syn = tcp::parse(&syn_ip.payload, stack_ip, peer_ip).unwrap();
    let peer_iss = 1_000u32;
    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        syn.src_port,
        peer_iss,
        syn.seq.wrapping_add(1),
        SYN | ACK,
        Some(1_200),
        &[],
    );
    stack.poll(10).unwrap();
    let ack_ip = recv(&mut peer);
    let ack = tcp::parse(&ack_ip.payload, stack_ip, peer_ip).unwrap();
    let acked = ack.seq;

    let start = peer_iss.wrapping_add(1);
    send_tcp(
        &mut peer,
        peer_ip,
        stack_ip,
        80,
        syn.src_port,
        start.wrapping_add(4),
        acked,
        ACK | PSH,
        None,
        b"BBBB",
    );
    send_tcp(&mut peer, peer_ip, stack_ip, 80, syn.src_port, start, acked, ACK | PSH, None, b"AAAA");
    stack.poll(20).unwrap();
    let mut buf = [0u8; 8];
    match stack.tcp_recv(conn, &mut buf).unwrap() {
        Recv::Data(n) => assert_eq!(&buf[..n], b"AAAABBBB"),
        other => panic!("expected reassembled data, got {other:?}"),
    }
}

#[test]
fn bad_checksum_is_dropped() {
    let stack_ip = Ipv4Addr::new(10, 0, 0, 1);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config(stack_ip));
    let mut packet = ipv4::build(Ipv4Params {
        identification: 1,
        ttl: 64,
        protocol: PROTO_ICMP,
        src: peer_ip,
        dst: stack_ip,
        df: true,
        payload: &icmp::build_echo(false, 1, 1, b"nope"),
    })
    .unwrap();
    packet[10] ^= 0xff;
    peer.send(&packet).unwrap();
    stack.poll(1).unwrap();
    assert!(stack.counters.rx_drop >= 1);
    assert!(peer.try_recv().unwrap().is_none());
}

fn v6_config() -> (StackConfig, Ipv6Addr) {
    let local = Ipv6Addr::new(0xfd00, 0x200, 0, 0, 0, 0, 0, 2);
    let mut config = StackConfig::new(Ipv4Addr::new(10, 0, 0, 1));
    config.local_ipv6 = Some(local);
    config.rto_ms = 100;
    (config, local)
}

fn recv6(phy: &mut ChannelPhy) -> rustnet_core::ipv6::Ipv6Packet {
    let bytes = phy.try_recv().unwrap().expect("peer expected a packet");
    ipv6::parse(&bytes).expect("peer received a valid IPv6 packet")
}

fn send6(phy: &mut ChannelPhy, src: Ipv6Addr, dst: Ipv6Addr, next: u8, hop: u8, payload: &[u8]) {
    phy.send(&ipv6::build(src, dst, next, hop, payload).unwrap()).unwrap();
}

#[test]
fn ipv6_echo_and_neighbor_advertisement() {
    let peer_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let (config, stack_ip) = v6_config();
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config);

    stack.icmp_echo(peer_ip, 7, 1, b"abc").unwrap();
    let request = recv6(&mut peer);
    assert_eq!(request.header.next_header, PROTO_ICMPV6);
    assert_eq!(request.header.hop_limit, 64);
    let message = icmpv6::parse(&request.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(message.icmp_type, icmpv6::ECHO_REQUEST);

    send6(
        &mut peer,
        peer_ip,
        stack_ip,
        PROTO_ICMPV6,
        64,
        &icmpv6::build_echo(true, 7, 1, b"abc", peer_ip, stack_ip),
    );
    stack.poll(1).unwrap();
    let replies = stack.take_icmp_replies();
    assert_eq!(replies[0].src, IpAddr::V6(peer_ip));

    let solicit = icmpv6::build_neighbor_solicit(peer_ip, ipv6::solicited_node(stack_ip), stack_ip);
    send6(&mut peer, peer_ip, ipv6::solicited_node(stack_ip), PROTO_ICMPV6, 255, &solicit);
    stack.poll(2).unwrap();
    let advert = recv6(&mut peer);
    assert_eq!(advert.header.hop_limit, 255);
    let parsed = icmpv6::parse(&advert.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(parsed.icmp_type, icmpv6::NEIGHBOR_ADVERT);
    assert_eq!(parsed.target, Some(stack_ip));
}

#[test]
fn ipv6_udp_datagram() {
    let peer_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let (config, stack_ip) = v6_config();
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config);
    let id = stack.udp_bind(0).unwrap();
    let local = stack.udp_port(id).unwrap();
    stack.udp_send(id, peer_ip, 9, b"hi").unwrap();
    let sent = recv6(&mut peer);
    let datagram = udp::parse(&sent.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(datagram.payload, b"hi");
    assert_eq!(sent.header.next_header, PROTO_UDP);

    let reply = udp::build(9, local, b"echo-hi", peer_ip, stack_ip).unwrap();
    send6(&mut peer, peer_ip, stack_ip, PROTO_UDP, 64, &reply);
    stack.poll(1).unwrap();
    let got = stack.udp_recv(id).unwrap().unwrap();
    assert_eq!(got.src, IpAddr::V6(peer_ip));
    assert_eq!(got.data, b"echo-hi");
}

#[test]
fn ipv6_tcp_handshake() {
    let peer_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let (config, stack_ip) = v6_config();
    let (stack_phy, mut peer) = ChannelPhy::pair();
    let mut stack = Stack::new(stack_phy, config);
    let conn = stack.tcp_connect(peer_ip, 80).unwrap();
    let syn_ip = recv6(&mut peer);
    let syn = tcp::parse(&syn_ip.payload, stack_ip, peer_ip).unwrap();
    assert_eq!(syn.flags & SYN, SYN);
    assert_eq!(syn.mss, Some(1_220));

    let segment = tcp::build(
        80,
        syn.src_port,
        1_000,
        syn.seq.wrapping_add(1),
        SYN | ACK,
        65_535,
        Some(1_200),
        &[],
        peer_ip,
        stack_ip,
    );
    send6(&mut peer, peer_ip, stack_ip, PROTO_TCP, 64, &segment);
    stack.poll(10).unwrap();
    assert!(stack.drain_events().iter().any(|event| matches!(
        event,
        StackEvent::Connected { conn: id } if *id == conn
    )));
    let ack = tcp::parse(&recv6(&mut peer).payload, stack_ip, peer_ip).unwrap();
    assert_eq!(ack.flags & ACK, ACK);
    assert_eq!(ack.ack, 1_001);
}
