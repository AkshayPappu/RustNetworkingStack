# Rust Networking Stack

A userspace IPv4 and IPv6 stack written in Rust. An application sends traffic through this stack. The daemon builds ICMP, UDP, and TCP packets, and Windows only carries the finished IP packets between a virtual adapter and the real NIC.

DNS and TLS run in the client, on top of a TCP connection the stack has already opened. Header layouts follow the IPv4, IPv6, ICMP, ICMPv6, neighbor discovery, UDP, and TCP RFCs. TLS is [rustls](https://github.com/rustls/rustls).

## What is implemented

| Layer | In this repo |
| --- | --- |
| IPv4 | Header checksum, TTL 64, don't-fragment set. No options on send, no fragmentation. |
| IPv6 | Hop limit 64. Packets that are not TCP, UDP, or ICMPv6 are dropped, including fragments. |
| ICMP | Echo request and reply. Port unreachable when UDP arrives for a closed port. |
| ICMPv6 | Echo, plus neighbor advertisements for the stack's own address. |
| UDP | Bind, send, and receive. The checksum covers the IPv4 or IPv6 pseudo-header. |
| TCP | Active open and listen, one state machine for both address families. Cumulative ACK, a small out-of-order buffer, retransmission with backoff, and a FIN close. The only option is MSS. |
| DNS | One query to `1.1.1.1` for A and AAAA. A truncated UDP answer is repeated on TCP port 53. |
| TLS | `rustls` after TCP is connected. The certificate is checked against the name you pass. |

TCP states: Closed, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, LastAck, TimeWait.

Still open: congestion control, SACK, window scaling, timestamps, IP fragmentation, and a DNS cache.

## How a packet moves

```mermaid
flowchart LR
  app["Application"]
  client["rustnet-client"]
  daemon["rustnet-daemon"]
  win["Windows"]
  peer["Remote host"]

  app --> client
  client <-->|"named pipe"| daemon
  daemon <-->|"IP packets"| win
  win <-->|"NIC"| peer
```

| Piece | Job |
| --- | --- |
| Application | Calls `ping`, `udp_bind`, `tcp_connect`, or `connect_tls`. |
| `rustnet-client` | The library the application links. It speaks the pipe protocol, sends the DNS query, and wraps a connected stream in TLS. |
| `rustnet-daemon` | Owns the stack. One thread reads Wintun. One thread runs the protocols. Pipe threads only move bytes. |
| `rustnet-core` | Checksums, headers, and the socket table. No Windows APIs. Tests feed it packets through an in-memory pipe. |
| Windows | Wintun exchanges raw IP packets with the daemon. Windows routes them, NATs `10.200.0.2` out the physical NIC, and does ARP, neighbor discovery, and Ethernet. |

IPv6 has no NAT here. A live IPv6 packet leaves when Windows can forward between the virtual adapter and an interface that already has IPv6.

Fetching one page:

```mermaid
sequenceDiagram
  participant App
  participant Stack as Daemon
  participant Net as Network

  App->>Stack: resolve www.example.com
  Stack->>Net: DNS query to 1.1.1.1
  Net-->>Stack: address
  Stack-->>App: address
  App->>Stack: TCP connect port 443
  Stack->>Net: SYN, SYN-ACK, ACK
  Stack-->>App: connected
  App->>Stack: TLS handshake, then GET
  Net-->>Stack: response
  Stack-->>App: response bytes
```

## Crates

| Crate | Role |
| --- | --- |
| `rustnet-core` | The protocols. Start at `checksum.rs`, then `ipv4.rs`, `ipv6.rs`, `icmp.rs`, `icmpv6.rs`, `udp.rs`, `tcp.rs`, `stack.rs`. |
| `rustnet-ipc` | Length-prefixed messages on `\\.\pipe\rustnet`. |
| `rustnet-daemon` | The process that ties the stack to Wintun. |
| `rustnet-client` | What an application links. `dns.rs` and `tls.rs` sit on top of the byte stream. |

## Addresses

| | Address |
| --- | --- |
| Windows side of the `RustNet` adapter | `10.200.0.1/24`, `fd00:200::1/64` |
| Stack source address | `10.200.0.2`, `fd00:200::2` |
| MTU | 1280. TCP MSS is MTU minus 40 on IPv4 and minus 60 on IPv6. |

## Run the tests

Protocol tests use a scripted peer in memory. They do not need Administrator or `wintun.dll`.

```powershell
cargo test
```

## Run on the real network

1. Download `wintun.dll` from [wintun.net](https://www.wintun.net/) and put it next to `rustnet-daemon.exe`. Do not commit the DLL.
2. From an elevated PowerShell, build and start the daemon. It creates the `RustNet` adapter and listens on `\\.\pipe\rustnet`. Wintun sets the IPv4 address only.

```powershell
cargo build -p rustnet-daemon --release
.\target\release\rustnet-daemon.exe
```

3. From a second elevated PowerShell, turn on forwarding and NAT:

```powershell
.\scripts\enable-nat.ps1
```

The script also assigns `fd00:200::1/64`. Windows usually allows only one NAT, so the script stops if WSL or Hyper-V already created one. `cargo test` does not need this step.

4. From a normal shell, with the daemon still running:

```powershell
cargo run -p rustnet-client --example ping -- 1.1.1.1
cargo run -p rustnet-client --example ping -- 2606:4700:4700::1111
cargo run -p rustnet-client --example ping -- www.atptour.com
cargo run -p rustnet-client --example udp_echo -- 1.1.1.1 53 hi
cargo run -p rustnet-client --example https_get -- www.atptour.com
```

`ping` takes an IPv4 address, an IPv6 address, or a hostname. A hostname uses the first A record, or the first AAAA record when there is no A record. `udp_echo` prints the UDP payload that comes back. `https_get` resolves the name, checks the certificate, sends `GET / HTTP/1.0`, and prints the body.

If an IPv4 ping times out, confirm `RustNetNat` exists, IPv4 forwarding is on for `RustNet` and for the NIC with the default route, and Windows Firewall is not dropping the forwarded traffic. An IPv6 ping also needs the on-link route and an interface that already has IPv6.
