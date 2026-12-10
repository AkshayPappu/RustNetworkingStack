# Rust Networking Stack

A from-scratch userspace IPv4 and IPv6 stack for learning Rust and networking. An application does not open kernel sockets for its traffic. It talks to the `rustnet` process. That process builds and parses ICMP, UDP, and TCP itself, and it can resolve a name and wrap a connection in TLS. Windows only moves the finished packets between a Wintun adapter and the physical NIC. TLS and DNS are not kernel features and not part of `tcp.rs`.

Header layouts follow [RFC 791](https://www.rfc-editor.org/rfc/rfc791) (IPv4), [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) (IPv6), [RFC 792](https://www.rfc-editor.org/rfc/rfc792) (ICMP), [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443) (ICMPv6), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861) (neighbor discovery), [RFC 768](https://www.rfc-editor.org/rfc/rfc768) (UDP), and [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) (TCP). The code does not wrap another TCP/IP stack. TLS is [rustls](https://github.com/rustls/rustls) on the client.

## Who does what

```mermaid
flowchart LR
  app["Application
  opens connections
  resolves a name
  wraps a connection in TLS
  uses no kernel sockets"]
  rust["Rust process
  socket table
  TCP handshake, ACKs, retransmit, close
  UDP datagrams
  ICMP and ICMPv6 echo
  IPv4 and IPv6 headers"]
  kernel["Windows kernel
  Wintun moves raw IP packets
  routes between adapter and NIC
  NATs 10.200.0.2 to this PC
  forwards IPv6 when a path exists
  ARP, neighbor discovery, Ethernet, NIC driver"]

  app -->|"named pipe"| rust
  rust -->|"WintunSendPacket
  finished IP packet"| kernel
  kernel -->|"WintunReceivePacket
  finished IP packet"| rust
  kernel <-->|"bits on the wire"| peer["Remote host"]
```

| Part | Responsibility |
| --- | --- |
| Application | Calls `tcp_connect`, `send`, `recv`, `udp_bind`, or `ping` on the `rustnet-client` library. It can resolve a hostname and wrap the byte stream in TLS. Those bytes never go through `std::net` sockets. TLS and DNS live in the client, not in `tcp.rs`. |
| Rust process | Owns the socket table, IPv4 and IPv6 headers, checksums, ICMP, ICMPv6 (echo and neighbor advertisements), UDP, and the one TCP state machine (handshake, acknowledgements, retransmission, close). |
| Windows kernel | The Wintun driver exchanges finished IP packets with the process. Windows routes them. IPv4 uses NAT so `10.200.0.2` can leave this PC. IPv6 uses an on-link route and forwarding. Windows then does ARP or neighbor discovery, Ethernet, and the NIC driver. |

NAT is part of the kernel's job on a shared Windows NIC. The internet can reply to this PC, and Windows will not reset our TCP segments, because it does not own `10.200.0.2`. IPv6 has no NAT in this project. A live IPv6 packet leaves only when Windows can forward between the fake card and an interface that already has IPv6.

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

- Wintun adapter `RustNet` is `10.200.0.1/24` (the Windows side of the tunnel) and `fd00:200::1/64`.
- The stack's source addresses are `10.200.0.2` and `fd00:200::2`.
- IPv4 outbound: the daemon injects an IPv4 packet into Windows (`Session::send_packet`). Forwarding and `New-NetNat` on `10.200.0.0/24` send it out the physical NIC. Return traffic for `10.200.0.2` comes back through `RustNet`.
- IPv6: `scripts/enable-nat.ps1` assigns `fd00:200::1/64` and an on-link route, then turns on forwarding. There is no IPv6 NAT. Neighbor advertisements for `fd00:200::2` make Windows send those packets into the fake card. Live IPv6 continues only if some other interface already has IPv6 and forwarding is enabled on it.
- MTU is 1280. The stack does not fragment. TCP MSS is MTU minus 40 for IPv4 and MTU minus 60 for IPv6.

## Crates

| Crate | Role |
| --- | --- |
| `rustnet-core` | Checksums, IPv4, IPv6, ICMP, ICMPv6, UDP, TCP, and the socket table. No Windows APIs. A `PacketIo` trait is the wire. |
| `rustnet-ipc` | Length-prefixed messages on `\\.\pipe\rustnet`. |
| `rustnet-daemon` | The process. One thread reads Wintun. One thread owns the stack. Pipe threads only move bytes. |
| `rustnet-client` | The library an application links. `dns.rs` sends one stub query. TLS is a `rustls` wrapper around an already connected stream. |

Reading order matches the code: `checksum.rs`, `ipv4.rs`, `ipv6.rs`, `icmp.rs`, `icmpv6.rs`, `udp.rs`, `tcp.rs`, `stack.rs`, `tests/scripted_peer.rs`, then the daemon. In the client, read `dns.rs` and the `rustls` wrapper after the byte stream exists.

## What v1 implements

- IPv4 endpoint. Header checksum, TTL 64, DF set, no options on send, no fragmentation.
- IPv6 header. Hop limit 64, no header checksum. Packets whose next header is not TCP, UDP, or ICMPv6 are dropped, and fragments are dropped.
- ICMP echo (ping and answer a ping) and ICMP port unreachable for a closed UDP port.
- ICMPv6 echo and neighbor advertisements for the stack's own address.
- UDP bind, send, and receive. The checksum covers the IPv4 or IPv6 pseudo-header.
- TCP active and passive open, one state machine for both address families. States: Closed, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, LastAck, TimeWait.
- Cumulative ACK, a small out-of-order buffer, retransmission with exponential backoff, and FIN close.
- MSS option only. No window scale, SACK, timestamps, or congestion control.
- DNS is a stub query to `1.1.1.1` for A and AAAA. A truncated UDP answer is repeated on TCP port 53. There is no cache and no recursive resolver.
- TLS is `rustls` on the client, after TCP is connected. The certificate name is checked.

Later exercises: congestion control, SACK, window scaling, and IP fragmentation.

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

The daemon creates the `RustNet` adapter at `10.200.0.1/24`, gives the stack `10.200.0.2` and `fd00:200::2`, and listens on `\\.\pipe\rustnet`. The Wintun API only sets the IPv4 address. The script below assigns `fd00:200::1`.

3. In another elevated PowerShell, enable forwarding, NAT, and the IPv6 address:

```powershell
.\scripts\enable-nat.ps1
```

The script refuses to create a second NAT if `Get-NetNat` already shows one (common with WSL or Hyper-V). Windows often allows only one `NetNat`. It still assigns the IPv6 address and on-link route when the adapter exists. Protocol tests still run without it.

4. From a normal shell, with the daemon still running:

```powershell
cargo run -p rustnet-client --example ping -- 1.1.1.1
cargo run -p rustnet-client --example ping -- www.atptour.com
cargo run -p rustnet-client --example ping -- 2606:4700:4700::1111
cargo run -p rustnet-client --example udp_echo -- 1.1.1.1 53 hi
cargo run -p rustnet-client --example https_get -- www.atptour.com
```

`ping` takes an IPv4 literal, an IPv6 literal, or a hostname. A hostname is resolved through `1.1.1.1` on the fake card. The first A record is used, or the first AAAA record when the name has no A record. `udp_echo` prints whatever UDP payload comes back. Port 53 on `1.1.1.1` may answer with a DNS error packet; any payload proves the stack delivered a datagram. `https_get` resolves the name, connects to port 443, checks the certificate against that name, then sends `GET / HTTP/1.0` and prints the response.

If a live IPv4 ping times out, check that `RustNetNat` exists, that IPv4 forwarding is enabled on `RustNet` and on the NIC that has the default route, and that Windows Firewall is not dropping forwarded traffic. An IPv6 ping also needs the on-link route and an interface that already has IPv6.

## Pipe protocol

Each frame is a little-endian `u32` length, then a body. The body starts with a `u8` type tag. Integers in the body are little-endian. An address is a family byte (`4` or `6`) plus 4 or 16 octets, not four octets alone.

Commands (application to daemon): `TcpConnect`, `TcpListen`, `TcpSend`, `TcpClose`, `UdpBind`, `UdpSend`, `UdpClose`, `Unlisten`, `IcmpEcho`.

Events (daemon to application): `Connected`, `Listening`, `Accepted`, `Data`, `UdpBound`, `UdpDatagram`, `IcmpReply`, `Closed`, `Error`, `Ack`.

`Ack` is the daemon confirming how many bytes of a `TcpSend` or `UdpSend` it queued. The client sends the rest if the socket buffer was short.
