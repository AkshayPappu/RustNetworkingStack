# Rust Networking Stack

A from-scratch userspace IPv4 stack for learning Rust and networking. An application does not open kernel sockets for its traffic. It talks to the `rustnet` process. That process builds and parses ICMP, UDP, and TCP itself. Windows only moves the finished IPv4 packets between a Wintun adapter and the physical NIC.

Header layouts follow [RFC 791](https://www.rfc-editor.org/rfc/rfc791) (IPv4), [RFC 792](https://www.rfc-editor.org/rfc/rfc792) (ICMP), [RFC 768](https://www.rfc-editor.org/rfc/rfc768) (UDP), and [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) (TCP). The code does not wrap another TCP/IP stack.

## Who does what

```mermaid
flowchart LR
  app["Application
  opens connections
  sends and receives bytes
  uses no kernel sockets"]
  rust["Rust process
  socket table
  TCP handshake, ACKs, retransmit, close
  UDP datagrams
  ICMP echo
  IPv4 headers and checksums"]
  kernel["Windows kernel
  Wintun moves raw IP packets
  routes between adapter and NIC
  NATs 10.200.0.2 to this PC
  ARP, Ethernet, NIC driver"]

  app -->|"named pipe"| rust
  rust -->|"WintunSendPacket
  outbound IPv4"| kernel
  kernel -->|"WintunReceivePacket
  return IPv4"| rust
  kernel <-->|"bits on the wire"| peer["Remote host"]
```

| Part | Responsibility |
| --- | --- |
| Application | Calls `tcp_connect`, `send`, `recv`, `udp_bind`, or `ping` on the `rustnet-client` library. Those bytes never go through `std::net` sockets. |
| Rust process | Owns the socket table, IPv4 headers, checksums, ICMP, UDP, and the TCP state machine (handshake, acknowledgements, retransmission, close). |
| Windows kernel | The Wintun driver exchanges raw IPv4 packets with the process. Windows routes them, NATs `10.200.0.2` to this PC's real address, then does ARP, Ethernet, and the NIC driver. |

NAT is part of the kernel's job on a shared Windows NIC. The internet can reply to this PC, and Windows will not reset our TCP segments, because it does not own `10.200.0.2`.

One outbound connection:

```mermaid
sequenceDiagram
  participant App
  participant Rust as RustProcess
  participant Win as WindowsKernel
  participant Peer as RemoteHost
  App->>Rust: connect 1.1.1.1:80
  Rust->>Rust: build TCP SYN inside IPv4
  Rust->>Win: send IP packet into Wintun
  Win->>Win: route, NAT, ARP, Ethernet
  Win->>Peer: frame on the NIC
  Peer->>Win: SYN-ACK frame
  Win->>Win: undo NAT, route to Wintun
  Win->>Rust: deliver IP packet
  Rust->>Rust: check TCP, send ACK
  Rust->>App: connected
```

## Addresses

- Wintun adapter `RustNet` is `10.200.0.1/24` (the Windows side of the tunnel).
- The stack's source address is `10.200.0.2`.
- Outbound: the daemon injects an IPv4 packet into Windows (`Session::send_packet`). Forwarding and `New-NetNat` on `10.200.0.0/24` send it out the physical NIC.
- Return: Windows routes `10.200.0.2` back out `RustNet`. The daemon reads it with `receive_blocking`.
- MTU is 1280. The stack does not fragment. TCP MSS is `MTU - 40`, so each segment fits in one IPv4 packet.

## Crates

| Crate | Role |
| --- | --- |
| `rustnet-core` | Checksums, IPv4, ICMP, UDP, TCP, and the socket table. No Windows APIs. A `PacketIo` trait is the wire. |
| `rustnet-ipc` | Length-prefixed messages on `\\.\pipe\rustnet`. |
| `rustnet-daemon` | The process. One thread reads Wintun. One thread owns the stack. Pipe threads only move bytes. |
| `rustnet-client` | The library an application links. |

Reading order matches the code: `checksum.rs`, `ipv4.rs`, `icmp.rs`, `udp.rs`, `tcp.rs`, `stack.rs`, `tests/scripted_peer.rs`, then the daemon.

## What v1 implements

- IPv4 endpoint. Header checksum, TTL 64, DF set, no options on send, no fragmentation.
- ICMP echo (ping and answer a ping) and ICMP port unreachable for a closed UDP port.
- UDP bind, send, and receive, with a checksum over the IPv4 pseudo-header.
- TCP active and passive open. States: Closed, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, LastAck, TimeWait.
- Cumulative ACK, a small out-of-order buffer, retransmission with exponential backoff, and FIN close.
- MSS option only. No window scale, SACK, timestamps, or congestion control.

Later exercises: congestion control, SACK, window scaling, IPv6, IP fragmentation, and DNS. The HTTP example takes a numeric address.

## Build and test the protocol code

Protocol tests use an in-memory pipe and a scripted peer. They do not need Administrator or `wintun.dll`.

```powershell
cargo test
```

## Run against the real network

1. Download `wintun.dll` from [wintun.net](https://www.wintun.net/) and place it next to `rustnet-daemon.exe` (or in the working directory). Do not commit the DLL.
2. Build and start the daemon from an elevated PowerShell:

```powershell
cargo build -p rustnet-daemon --release
.\target\release\rustnet-daemon.exe
```

The daemon creates the `RustNet` adapter at `10.200.0.1/24` and listens on `\\.\pipe\rustnet`.

3. In another elevated PowerShell, enable forwarding and NAT:

```powershell
.\scripts\enable-nat.ps1
```

The script refuses to create a second NAT if `Get-NetNat` already shows one (common with WSL or Hyper-V). Windows often allows only one `NetNat`. Protocol tests still run without it.

4. From a normal shell, with the daemon still running:

```powershell
cargo run -p rustnet-client --example ping -- 1.1.1.1
cargo run -p rustnet-client --example udp_echo -- 1.1.1.1 53 hi
cargo run -p rustnet-client --example http_get -- 1.1.1.1 /
```

`udp_echo` prints whatever UDP payload comes back. Port 53 on `1.1.1.1` may answer with a DNS error packet; any payload proves the stack delivered a datagram. `http_get` sends `GET / HTTP/1.0` and prints the response.

If a live ping times out, check that `RustNetNat` exists, that IPv4 forwarding is enabled on `RustNet` and on the NIC that has the default route, and that Windows Firewall is not dropping forwarded traffic.

## Pipe protocol

Each frame is a little-endian `u32` length, then a body. The body starts with a `u8` type tag. Integers in the body are little-endian. IPv4 addresses are four octets in order.

Commands (application to daemon): `TcpConnect`, `TcpListen`, `TcpSend`, `TcpClose`, `UdpBind`, `UdpSend`, `UdpClose`, `Unlisten`, `IcmpEcho`.

Events (daemon to application): `Connected`, `Listening`, `Accepted`, `Data`, `UdpBound`, `UdpDatagram`, `IcmpReply`, `Closed`, `Error`, `Ack`.

`Ack` is the daemon confirming how many bytes of a `TcpSend` or `UdpSend` it queued. The client sends the rest if the socket buffer was short.
