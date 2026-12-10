//! The rustnet process.
//!
//! One thread blocks in Wintun, reading packets Windows routed back to
//! the adapter. One thread owns the stack and is the only code that changes
//! TCP, UDP, or ICMP state. Pipe threads move bytes and nothing else.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustnet_core::phy::QueuePhy;
use rustnet_core::{Recv, Stack, StackConfig, StackEvent};
use rustnet_ipc::{accept, ClientMsg, ServerMsg, PIPE_NAME};

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const STACK_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x200, 0, 0, 0, 0, 0, 2);
const ADAPTER_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
const ADAPTER_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const ADAPTER_GUID: u128 = 0x4e8a_7c21_5b19_4d2e_a6c3_91f0_88ab_17cd;

static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

enum Work {
    Packet(Vec<u8>),
    Command(Command),
    Tick,
}

enum Command {
    Attach { id: u64, tx: Sender<ServerMsg> },
    Msg { id: u64, msg: ClientMsg },
    Gone { id: u64 },
}

struct Client {
    tx: Sender<ServerMsg>,
}

struct Daemon {
    clients: HashMap<u64, Client>,
    conn_client: HashMap<u64, u64>,
    pending_connect: HashMap<u64, (u64, u64)>,
    listener_client: HashMap<u64, u64>,
    udp_client: HashMap<u64, u64>,
    conns: Vec<u64>,
    udp_ids: Vec<u64>,
    dead: HashSet<u64>,
    pings: HashMap<(u16, u16), (u64, u64, Instant)>,
    icmp_seq: u16,
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    if let Err(err) = run() {
        eprintln!("rustnet-daemon: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let dll = find_wintun_dll()?;
    log::info!("loading {}", dll.display());
    let wintun = unsafe { wintun::load_from_path(&dll) }.map_err(|err| {
        format!(
            "could not load wintun.dll ({err}). Run this process as Administrator after placing wintun.dll beside the executable. Download it from https://www.wintun.net/"
        )
    })?;

    let adapter = match wintun::Adapter::open(&wintun, "RustNet") {
        Ok(adapter) => adapter,
        Err(err) => {
            log::info!("RustNet is not open yet ({err:?}); creating it");
            wintun::Adapter::create(&wintun, "RustNet", "RustNet", Some(ADAPTER_GUID)).map_err(|err| {
                format!(
                    "could not create the RustNet adapter ({err:?}). Start this process from an elevated PowerShell."
                )
            })?
        }
    };
    adapter.set_mtu(1280).map_err(|err| format!("set MTU: {err:?}"))?;
    adapter
        .set_address(ADAPTER_IP)
        .map_err(|err| format!("set adapter address: {err:?}"))?;
    adapter
        .set_netmask(ADAPTER_MASK)
        .map_err(|err| format!("set adapter mask: {err:?}"))?;

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|err| format!("start Wintun session: {err:?}"))?,
    );

    log::info!("RustNet adapter is {ADAPTER_IP}/24 and fd00:200::1/64");
    log::info!("stack addresses are {STACK_IP} and {STACK_IPV6}, MTU 1280");
    log::info!("listening on {PIPE_NAME}");
    log::info!("if packets never return, run scripts\\enable-nat.ps1 from an elevated PowerShell");

    let (work_tx, work_rx) = mpsc::channel();
    let nic_tx = work_tx.clone();
    let nic_session = Arc::clone(&session);
    thread::spawn(move || nic_loop(nic_session, nic_tx));
    let tick_tx = work_tx.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(10));
        if tick_tx.send(Work::Tick).is_err() {
            break;
        }
    });
    let accept_tx = work_tx;
    thread::spawn(move || accept_loop(accept_tx));

    let mut config = StackConfig::new(STACK_IP);
    config.local_ipv6 = Some(STACK_IPV6);
    let mut stack = Stack::new(QueuePhy::default(), config);
    let mut daemon = Daemon {
        clients: HashMap::new(),
        conn_client: HashMap::new(),
        pending_connect: HashMap::new(),
        listener_client: HashMap::new(),
        udp_client: HashMap::new(),
        conns: Vec::new(),
        udp_ids: Vec::new(),
        dead: HashSet::new(),
        pings: HashMap::new(),
        icmp_seq: 1,
    };
    let started = Instant::now();
    while let Ok(work) = work_rx.recv() {
        let now = started.elapsed().as_millis() as u64;
        stack.set_now(now);
        match work {
            Work::Packet(packet) => {
                log::debug!("wintun -> stack {} bytes", packet.len());
                stack.phy_mut().push_inbound(packet);
            }
            Work::Command(command) => handle_command(&mut daemon, &mut stack, command),
            Work::Tick => {}
        }
        turn(&mut daemon, &mut stack, &session, now);
    }
    let _ = session.shutdown();
    Ok(())
}

fn turn(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>, session: &Arc<wintun::Session>, now: u64) {
    for _ in 0..6 {
        if let Err(err) = stack.poll(now) {
            log::warn!("stack poll: {err}");
            break;
        }
        let flushed = flush_outbound(stack, session);
        let events = dispatch_events(daemon, stack);
        let reads = drain_sockets(daemon, stack);
        if !flushed && events == 0 && reads == 0 {
            break;
        }
    }
    let stale: Vec<(u16, u16)> = daemon
        .pings
        .iter()
        .filter(|(_, (_, _, start))| start.elapsed() > Duration::from_secs(5))
        .map(|(key, _)| *key)
        .collect();
    for key in stale {
        daemon.pings.remove(&key);
    }
}

fn flush_outbound(stack: &mut Stack<QueuePhy>, session: &Arc<wintun::Session>) -> bool {
    let mut any = false;
    while let Some(packet) = stack.phy_mut().pop_outbound() {
        any = true;
        log::debug!("stack -> wintun {} bytes", packet.len());
        if let Err(err) = send_to_wintun(session, &packet) {
            log::warn!("wintun send failed: {err}");
        }
    }
    any
}

fn send_to_wintun(session: &Arc<wintun::Session>, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > u16::MAX as usize {
        return Err(format!("refusing to send a {} byte packet", bytes.len()));
    }
    let mut packet = session
        .allocate_send_packet(bytes.len() as u16)
        .map_err(|err| format!("{err:?}"))?;
    packet.bytes_mut().copy_from_slice(bytes);
    session.send_packet(packet);
    Ok(())
}

fn dispatch_events(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>) -> usize {
    let events = stack.drain_events();
    let n = events.len();
    for event in events {
        match event {
            StackEvent::Connected { conn } => {
                if let Some((client, cookie)) = daemon.pending_connect.remove(&conn) {
                    log::info!("tcp {conn} connected");
                    send(daemon, client, ServerMsg::Connected { cookie, conn });
                }
            }
            StackEvent::Accepted { listener, conn, src, src_port } => {
                if let Some(client) = daemon.listener_client.get(&listener).copied() {
                    log::info!("tcp {conn} accepted on listener {listener} from {src}:{src_port}");
                    daemon.conn_client.insert(conn, client);
                    daemon.conns.push(conn);
                    send(
                        daemon,
                        client,
                        ServerMsg::Accepted { listener, conn, src, src_port },
                    );
                }
            }
            StackEvent::Reset { conn, reason } => {
                log::info!("tcp {conn} reset: {reason}");
                if let Some((client, cookie)) = daemon.pending_connect.remove(&conn) {
                    send(
                        daemon,
                        client,
                        ServerMsg::Error { cookie, message: reason.clone() },
                    );
                } else if let Some(client) = daemon.conn_client.get(&conn).copied() {
                    send(daemon, client, ServerMsg::Closed { conn, reason: format!("reset: {reason}") });
                }
                daemon.dead.insert(conn);
            }
            StackEvent::UdpUnreachable { bind, host, port } => {
                if let Some(client) = daemon.udp_client.get(&bind).copied() {
                    send(
                        daemon,
                        client,
                        ServerMsg::UdpError {
                            bind,
                            message: format!("udp {host}:{port} unreachable"),
                        },
                    );
                }
            }
        }
    }
    let replies = stack.take_icmp_replies();
    let replies_n = replies.len();
    for reply in replies {
        if let Some((client, cookie, started)) = daemon.pings.remove(&(reply.id, reply.seq)) {
            let rtt_ms = started.elapsed().as_millis() as u32;
            send(
                daemon,
                client,
                ServerMsg::IcmpReply {
                    cookie,
                    src: reply.src,
                    rtt_ms,
                    payload: reply.payload,
                },
            );
        }
    }
    n + replies_n
}

fn drain_sockets(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>) -> usize {
    let mut sent = 0;
    let conns = daemon.conns.clone();
    for conn in conns {
        if daemon.dead.contains(&conn) || daemon.pending_connect.contains_key(&conn) {
            continue;
        }
        let Some(client) = daemon.conn_client.get(&conn).copied() else { continue };
        let mut buf = [0u8; 4096];
        loop {
            match stack.tcp_recv(conn, &mut buf) {
                Ok(Recv::Data(n)) => {
                    send(daemon, client, ServerMsg::Data { conn, bytes: buf[..n].to_vec() });
                    sent += 1;
                }
                Ok(Recv::Eof) => {
                    send(daemon, client, ServerMsg::Closed { conn, reason: "eof".into() });
                    daemon.dead.insert(conn);
                    sent += 1;
                    break;
                }
                Ok(Recv::Empty) => break,
                Ok(Recv::Gone) => {
                    daemon.dead.insert(conn);
                    break;
                }
                Err(err) => {
                    send(daemon, client, ServerMsg::Closed { conn, reason: err.to_string() });
                    daemon.dead.insert(conn);
                    sent += 1;
                    break;
                }
            }
        }
    }
    let udp_ids = daemon.udp_ids.clone();
    for id in udp_ids {
        let Some(client) = daemon.udp_client.get(&id).copied() else { continue };
        while let Ok(Some(datagram)) = stack.udp_recv(id) {
            send(
                daemon,
                client,
                ServerMsg::UdpDatagram {
                    bind: id,
                    src: datagram.src,
                    src_port: datagram.src_port,
                    bytes: datagram.data,
                },
            );
            sent += 1;
        }
    }
    daemon.conns.retain(|id| !daemon.dead.contains(id));
    sent
}

fn handle_command(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>, command: Command) {
    match command {
        Command::Attach { id, tx } => {
            log::info!("client {id} connected");
            daemon.clients.insert(id, Client { tx });
        }
        Command::Gone { id } => drop_client(daemon, stack, id),
        Command::Msg { id, msg } => on_client_msg(daemon, stack, id, msg),
    }
}

fn on_client_msg(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>, client: u64, msg: ClientMsg) {
    match msg {
        ClientMsg::TcpConnect { cookie, dst, port } => match stack.tcp_connect(dst, port) {
            Ok(conn) => {
                daemon.pending_connect.insert(conn, (client, cookie));
                daemon.conn_client.insert(conn, client);
                daemon.conns.push(conn);
                log::info!("tcp {conn} connecting to {dst}:{port}");
            }
            Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
        },
        ClientMsg::TcpListen { cookie, port } => match stack.tcp_listen(port) {
            Ok(listener) => {
                daemon.listener_client.insert(listener, client);
                send(daemon, client, ServerMsg::Listening { cookie, listener });
            }
            Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
        },
        ClientMsg::TcpSend { cookie, conn, data } => {
            if daemon.conn_client.get(&conn).copied() != Some(client) {
                send(daemon, client, ServerMsg::Error { cookie, message: "no such connection".into() });
                return;
            }
            match stack.tcp_send(conn, &data) {
                Ok(n) => send(daemon, client, ServerMsg::Ack { cookie, n: n as u32 }),
                Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
            }
        }
        ClientMsg::TcpClose { conn } => {
            if daemon.conn_client.get(&conn).copied() == Some(client) {
                let _ = stack.tcp_close(conn);
            }
        }
        ClientMsg::Unlisten { listener } => {
            if daemon.listener_client.get(&listener).copied() == Some(client) {
                let _ = stack.tcp_unlisten(listener);
                daemon.listener_client.remove(&listener);
            }
        }
        ClientMsg::UdpBind { cookie, port } => match stack.udp_bind(port) {
            Ok(bind) => match stack.udp_port(bind) {
                Ok(actual) => {
                    daemon.udp_client.insert(bind, client);
                    daemon.udp_ids.push(bind);
                    send(daemon, client, ServerMsg::UdpBound { cookie, bind, port: actual });
                }
                Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
            },
            Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
        },
        ClientMsg::UdpSend { cookie, bind, dst, port, data } => {
            if daemon.udp_client.get(&bind).copied() != Some(client) {
                send(daemon, client, ServerMsg::Error { cookie, message: "no such udp socket".into() });
                return;
            }
            match stack.udp_send(bind, dst, port, &data) {
                Ok(()) => send(daemon, client, ServerMsg::Ack { cookie, n: data.len() as u32 }),
                Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
            }
        }
        ClientMsg::UdpClose { bind } => {
            if daemon.udp_client.get(&bind).copied() == Some(client) {
                let _ = stack.udp_close(bind);
                daemon.udp_client.remove(&bind);
                daemon.udp_ids.retain(|id| *id != bind);
            }
        }
        ClientMsg::IcmpEcho { cookie, dst, payload } => {
            daemon.icmp_seq = daemon.icmp_seq.wrapping_add(1).max(1);
            let seq = daemon.icmp_seq;
            let id = 0x5253;
            match stack.icmp_echo(dst, id, seq, &payload) {
                Ok(()) => {
                    daemon.pings.insert((id, seq), (client, cookie, Instant::now()));
                }
                Err(err) => send(daemon, client, ServerMsg::Error { cookie, message: err.to_string() }),
            }
        }
    }
}

fn drop_client(daemon: &mut Daemon, stack: &mut Stack<QueuePhy>, client: u64) {
    log::info!("client {client} disconnected");
    let conns: Vec<u64> = daemon
        .conn_client
        .iter()
        .filter(|(_, owner)| **owner == client)
        .map(|(id, _)| *id)
        .collect();
    for conn in conns {
        let _ = stack.tcp_abort(conn);
        daemon.dead.insert(conn);
        daemon.conn_client.remove(&conn);
        daemon.pending_connect.remove(&conn);
    }
    let listeners: Vec<u64> = daemon
        .listener_client
        .iter()
        .filter(|(_, owner)| **owner == client)
        .map(|(id, _)| *id)
        .collect();
    for listener in listeners {
        let _ = stack.tcp_unlisten(listener);
        daemon.listener_client.remove(&listener);
    }
    let udp: Vec<u64> = daemon
        .udp_client
        .iter()
        .filter(|(_, owner)| **owner == client)
        .map(|(id, _)| *id)
        .collect();
    for id in udp {
        let _ = stack.udp_close(id);
        daemon.udp_client.remove(&id);
        daemon.udp_ids.retain(|sock| *sock != id);
    }
    daemon.pings.retain(|_, (owner, _, _)| *owner != client);
    daemon.clients.remove(&client);
}

fn send(daemon: &mut Daemon, client: u64, msg: ServerMsg) {
    let failed = daemon.clients.get(&client).map(|slot| slot.tx.send(msg).is_err()).unwrap_or(true);
    if failed {
        daemon.clients.remove(&client);
    }
}

fn nic_loop(session: Arc<wintun::Session>, tx: Sender<Work>) {
    loop {
        match session.receive_blocking() {
            Ok(packet) => {
                let bytes = packet.bytes().to_vec();
                drop(packet);
                if tx.send(Work::Packet(bytes)).is_err() {
                    break;
                }
            }
            Err(err) => {
                log::error!("wintun read ended: {err:?}");
                break;
            }
        }
    }
}

fn accept_loop(tx: Sender<Work>) {
    loop {
        match accept(PIPE_NAME) {
            Ok((reader, writer)) => {
                let id = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
                let (event_tx, event_rx) = mpsc::channel();
                if tx.send(Work::Command(Command::Attach { id, tx: event_tx })).is_err() {
                    break;
                }
                let command_tx = tx.clone();
                thread::spawn(move || reader_loop(id, reader, command_tx));
                thread::spawn(move || writer_loop(writer, event_rx));
            }
            Err(err) => {
                log::error!("named pipe accept failed: {err}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn reader_loop(id: u64, pipe: rustnet_ipc::PipeEnd, tx: Sender<Work>) {
    loop {
        let body = match pipe.read_frame() {
            Ok(body) => body,
            Err(_) => break,
        };
        let msg = match ClientMsg::decode(&body) {
            Ok(msg) => msg,
            Err(err) => {
                log::warn!("client {id} sent a bad frame: {err}");
                break;
            }
        };
        if tx.send(Work::Command(Command::Msg { id, msg })).is_err() {
            break;
        }
    }
    let _ = tx.send(Work::Command(Command::Gone { id }));
}

fn writer_loop(pipe: rustnet_ipc::PipeEnd, rx: Receiver<ServerMsg>) {
    while let Ok(msg) = rx.recv() {
        if pipe.write_all(&msg.frame()).is_err() {
            break;
        }
    }
}

fn find_wintun_dll() -> Result<PathBuf, String> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|dir| dir.join("wintun.dll")));
    if let Some(path) = beside.as_ref() {
        if path.exists() {
            return Ok(path.clone());
        }
    }
    let cwd = std::env::current_dir().map(|dir| dir.join("wintun.dll")).ok();
    if let Some(path) = cwd.as_ref() {
        if path.exists() {
            return Ok(path.clone());
        }
    }
    Err(
        "wintun.dll was not found next to rustnet-daemon.exe or in the working directory. \
         Download it from https://www.wintun.net/ and do not commit the file."
            .into(),
    )
}
