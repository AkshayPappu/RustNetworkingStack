//! What an application links instead of opening a kernel socket.
//!
//! [`RustNet`] talks to the `rustnet-daemon` process over `\\.\pipe\rustnet`.
//! TCP, UDP, and ICMP then run inside that process.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustnet_ipc::{connect, ClientMsg, PipeEnd, ServerMsg, PIPE_NAME};

mod dns;
mod tls;

pub use tls::{wrap_tls, TlsStream};

/// A reply to [`RustNet::ping`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpAnswer {
    pub src: IpAddr,
    pub rtt_ms: u32,
    pub payload: Vec<u8>,
}

enum Inbound {
    Connected(u64),
    Listening(u64),
    UdpBound { id: u64, port: u16 },
    Ack(u32),
    Error(String),
    Data(Vec<u8>),
    Closed(String),
    Icmp(IcmpAnswer),
}

enum UdpNote {
    Datagram { src: IpAddr, src_port: u16, data: Vec<u8> },
    Error(String),
}

struct Incoming {
    conn: u64,
    src: IpAddr,
    src_port: u16,
    rx: Receiver<Inbound>,
}

struct Router {
    pending: HashMap<u64, Sender<Inbound>>,
    pending_udp: HashMap<u64, Sender<UdpNote>>,
    conns: HashMap<u64, Sender<Inbound>>,
    listeners: HashMap<u64, Sender<Incoming>>,
    listener_wait: HashMap<u64, Receiver<Incoming>>,
    udp: HashMap<u64, Sender<UdpNote>>,
}

impl Default for Router {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            pending_udp: HashMap::new(),
            conns: HashMap::new(),
            listeners: HashMap::new(),
            listener_wait: HashMap::new(),
            udp: HashMap::new(),
        }
    }
}

struct Inner {
    write: Mutex<PipeEnd>,
    router: Mutex<Router>,
    read: PipeEnd,
    reader: Mutex<Option<JoinHandle<()>>>,
    next_cookie: std::sync::atomic::AtomicU64,
}

/// Connection to a running daemon.
pub struct RustNet {
    inner: Arc<Inner>,
}

impl RustNet {
    pub fn connect_default() -> io::Result<Self> {
        Self::connect(PIPE_NAME)
    }

    pub fn connect(pipe_name: &str) -> io::Result<Self> {
        let (read, write) = connect(pipe_name)?;
        let inner = Arc::new(Inner {
            write: Mutex::new(write),
            router: Mutex::new(Router::default()),
            read,
            reader: Mutex::new(None),
            next_cookie: std::sync::atomic::AtomicU64::new(1),
        });
        let reader_inner = Arc::clone(&inner);
        let handle = thread::spawn(move || reader_loop(reader_inner));
        *inner.reader.lock().expect("reader lock") = Some(handle);
        Ok(Self { inner })
    }

    pub fn tcp_connect(&self, addr: impl Into<SocketAddr>) -> io::Result<TcpStream> {
        let addr = addr.into();
        let cookie = self.cookie();
        let rx = self.begin(cookie);
        self.write(&ClientMsg::TcpConnect { cookie, dst: addr.ip(), port: addr.port() })?;
        match wait(&rx, Duration::from_secs(10))? {
            Inbound::Connected(id) => Ok(TcpStream {
                inner: Arc::clone(&self.inner),
                id,
                rx,
                pending: VecDeque::new(),
                eof: false,
            }),
            Inbound::Error(message) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, message)),
            Inbound::Closed(reason) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
        }
    }

    pub fn tcp_listen(&self, port: u16) -> io::Result<TcpListener> {
        let cookie = self.cookie();
        let rx = self.begin(cookie);
        self.write(&ClientMsg::TcpListen { cookie, port })?;
        match wait(&rx, Duration::from_secs(5))? {
            Inbound::Listening(id) => {
                let accept_rx = self
                    .inner
                    .router
                    .lock()
                    .expect("router")
                    .listener_wait
                    .remove(&id)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "listener was not registered"))?;
                Ok(TcpListener { inner: Arc::clone(&self.inner), id, rx: accept_rx })
            }
            Inbound::Error(message) => Err(io::Error::other(message)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
        }
    }

    pub fn udp_bind(&self, port: u16) -> io::Result<UdpSocket> {
        let cookie = self.cookie();
        let (data_tx, data_rx) = mpsc::channel();
        {
            let mut router = self.inner.router.lock().expect("router");
            router.pending_udp.insert(cookie, data_tx);
        }
        let rx = self.begin(cookie);
        self.write(&ClientMsg::UdpBind { cookie, port })?;
        match wait(&rx, Duration::from_secs(5))? {
            Inbound::UdpBound { id, port } => Ok(UdpSocket {
                inner: Arc::clone(&self.inner),
                id,
                local_port: port,
                rx: data_rx,
            }),
            Inbound::Error(message) => Err(io::Error::other(message)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
        }
    }

    /// Dial `addr`, then run a TLS handshake. `server_name` is the name checked
    /// against the certificate.
    pub fn connect_tls(&self, addr: impl Into<SocketAddr>, server_name: &str) -> io::Result<TlsStream<TcpStream>> {
        let tcp = self.tcp_connect(addr)?;
        wrap_tls(tcp, server_name, tls::default_client_config()?)
    }

    /// Ask `1.1.1.1` for the A and AAAA records of `name`.
    /// IPv4 answers come first. A truncated UDP reply is repeated over TCP.
    pub fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let v4 = self.lookup(name, dns::TYPE_A)?;
        let v6 = self.lookup(name, dns::TYPE_AAAA)?;
        let mut out = v4;
        out.extend(v6);
        if out.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "dns lookup returned no address"));
        }
        Ok(out)
    }

    pub fn ping(&self, dst: impl Into<IpAddr>, payload: &[u8]) -> io::Result<IcmpAnswer> {
        let dst = dst.into();
        let cookie = self.cookie();
        let rx = self.begin(cookie);
        self.write(&ClientMsg::IcmpEcho { cookie, dst, payload: payload.to_vec() })?;
        match wait(&rx, Duration::from_secs(3))? {
            Inbound::Icmp(answer) => Ok(answer),
            Inbound::Error(message) => Err(io::Error::other(message)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
        }
    }

    fn lookup(&self, name: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
        let id = (self.cookie() & 0xffff) as u16;
        let packet = dns::query(id, name, qtype).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let reply = self.exchange_dns(&packet, id)?;
        if reply.rcode == 3 {
            return Ok(Vec::new());
        }
        if reply.rcode != 0 {
            return Err(io::Error::other(format!("dns rcode {}", reply.rcode)));
        }
        Ok(reply.addresses)
    }

    fn exchange_dns(&self, packet: &[u8], id: u16) -> io::Result<dns::DnsReply> {
        let resolver = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
        let udp = self.udp_bind(0)?;
        udp.send_to(packet, resolver)?;
        let (body, _) = udp.recv_from_timeout(Duration::from_secs(3))?;
        let reply = dns::parse(&body).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if reply.id != id {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "dns reply id did not match"));
        }
        if reply.truncated {
            return self.exchange_dns_tcp(packet, id, resolver);
        }
        Ok(reply)
    }

    fn exchange_dns_tcp(&self, packet: &[u8], id: u16, resolver: impl Into<SocketAddr>) -> io::Result<dns::DnsReply> {
        let mut tcp = self.tcp_connect(resolver)?;
        let mut frame = Vec::with_capacity(2 + packet.len());
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(packet);
        tcp.send(&frame)?;
        let mut len_buf = [0u8; 2];
        read_exact_tcp(&mut tcp, &mut len_buf)?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "dns tcp length is too large"));
        }
        let mut body = vec![0u8; len];
        read_exact_tcp(&mut tcp, &mut body)?;
        let reply = dns::parse(&body).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if reply.id != id {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "dns reply id did not match"));
        }
        Ok(reply)
    }

    fn cookie(&self) -> u64 {
        self.inner.next_cookie.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn begin(&self, cookie: u64) -> Receiver<Inbound> {
        let (tx, rx) = mpsc::channel();
        self.inner.router.lock().expect("router").pending.insert(cookie, tx);
        rx
    }

    fn write(&self, msg: &ClientMsg) -> io::Result<()> {
        self.inner.write.lock().expect("pipe write").write_all(&msg.frame())
    }
}

impl Drop for RustNet {
    fn drop(&mut self) {
        self.inner.read.close();
        self.inner.write.lock().expect("pipe write").close();
        if let Some(handle) = self.inner.reader.lock().expect("reader").take() {
            let _ = handle.join();
        }
    }
}

pub struct TcpStream {
    inner: Arc<Inner>,
    id: u64,
    rx: Receiver<Inbound>,
    pending: VecDeque<u8>,
    eof: bool,
}

impl TcpStream {
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        let mut off = 0;
        let mut stalls = 0;
        while off < data.len() {
            let end = (off + 8192).min(data.len());
            let cookie = self.inner.next_cookie.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, rx) = mpsc::channel();
            self.inner.router.lock().expect("router").pending.insert(cookie, tx);
            self.inner.write.lock().expect("pipe write").write_all(
                &ClientMsg::TcpSend { cookie, conn: self.id, data: data[off..end].to_vec() }.frame(),
            )?;
            match wait(&rx, Duration::from_secs(5))? {
                Inbound::Ack(0) => {
                    stalls += 1;
                    if stalls > 100 {
                        return Err(io::Error::new(io::ErrorKind::WouldBlock, "send buffer stayed full"));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Inbound::Ack(n) => {
                    stalls = 0;
                    off += n as usize;
                }
                Inbound::Error(message) => return Err(io::Error::new(io::ErrorKind::BrokenPipe, message)),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
            }
        }
        Ok(())
    }

    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            return Ok(copy_out(&mut self.pending, buf));
        }
        if self.eof {
            return Ok(0);
        }
        loop {
            match self.rx.recv() {
                Ok(Inbound::Data(bytes)) => {
                    self.pending.extend(bytes);
                    return Ok(copy_out(&mut self.pending, buf));
                }
                Ok(Inbound::Closed(reason)) if reason == "eof" => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(Inbound::Closed(reason)) | Ok(Inbound::Error(reason)) => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, reason));
                }
                Ok(_) => continue,
                Err(_) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "daemon closed")),
            }
        }
    }
}

impl Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf)
    }
}

impl Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let _ = self.inner.write.lock().expect("pipe write").write_all(&ClientMsg::TcpClose { conn: self.id }.frame());
    }
}

pub struct TcpListener {
    inner: Arc<Inner>,
    id: u64,
    rx: Receiver<Incoming>,
}

impl TcpListener {
    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let incoming = self.rx.recv().map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "daemon closed"))?;
        let addr = SocketAddr::new(incoming.src, incoming.src_port);
        let stream = TcpStream {
            inner: Arc::clone(&self.inner),
            id: incoming.conn,
            rx: incoming.rx,
            pending: VecDeque::new(),
            eof: false,
        };
        Ok((stream, addr))
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let _ = self
            .inner
            .write
            .lock()
            .expect("pipe write")
            .write_all(&ClientMsg::Unlisten { listener: self.id }.frame());
    }
}

pub struct UdpSocket {
    inner: Arc<Inner>,
    id: u64,
    local_port: u16,
    rx: Receiver<UdpNote>,
}

impl UdpSocket {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn send_to(&self, data: &[u8], addr: impl Into<SocketAddr>) -> io::Result<()> {
        let addr = addr.into();
        let cookie = self.inner.next_cookie.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.inner.router.lock().expect("router").pending.insert(cookie, tx);
        self.inner.write.lock().expect("pipe write").write_all(
            &ClientMsg::UdpSend {
                cookie,
                bind: self.id,
                dst: addr.ip(),
                port: addr.port(),
                data: data.to_vec(),
            }
            .frame(),
        )?;
        match wait(&rx, Duration::from_secs(5))? {
            Inbound::Ack(_) => Ok(()),
            Inbound::Error(message) => Err(io::Error::other(message)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected daemon reply")),
        }
    }

    pub fn recv_from_timeout(&self, timeout: Duration) -> io::Result<(Vec<u8>, SocketAddr)> {
        match self.rx.recv_timeout(timeout) {
            Ok(UdpNote::Datagram { src, src_port, data }) => Ok((data, SocketAddr::new(src, src_port))),
            Ok(UdpNote::Error(message)) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, message)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(io::ErrorKind::TimedOut, "udp recv timed out")),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::new(io::ErrorKind::ConnectionAborted, "daemon closed"))
            }
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let _ = self.inner.write.lock().expect("pipe write").write_all(&ClientMsg::UdpClose { bind: self.id }.frame());
    }
}

fn wait(rx: &Receiver<Inbound>, timeout: Duration) -> io::Result<Inbound> {
    match rx.recv_timeout(timeout) {
        Ok(msg) => Ok(msg),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(io::ErrorKind::TimedOut, "daemon did not answer")),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "daemon closed")),
    }
}

fn read_exact_tcp(tcp: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = tcp.recv(&mut buf[off..])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "dns connection closed"));
        }
        off += n;
    }
    Ok(())
}

fn copy_out(pending: &mut VecDeque<u8>, buf: &mut [u8]) -> usize {
    let n = buf.len().min(pending.len());
    for slot in buf.iter_mut().take(n) {
        *slot = pending.pop_front().unwrap();
    }
    n
}

fn reader_loop(inner: Arc<Inner>) {
    loop {
        let body = match inner.read.read_frame() {
            Ok(body) => body,
            Err(_) => break,
        };
        let msg = match ServerMsg::decode(&body) {
            Ok(msg) => msg,
            Err(_) => break,
        };
        route(&inner, msg);
    }
}

fn route(inner: &Inner, msg: ServerMsg) {
    let mut router = inner.router.lock().expect("router");
    match msg {
        ServerMsg::Connected { cookie, conn } => {
            if let Some(tx) = router.pending.remove(&cookie) {
                router.conns.insert(conn, tx.clone());
                let _ = tx.send(Inbound::Connected(conn));
            }
        }
        ServerMsg::Listening { cookie, listener } => {
            let (tx, rx) = mpsc::channel();
            router.listeners.insert(listener, tx);
            router.listener_wait.insert(listener, rx);
            if let Some(tx) = router.pending.remove(&cookie) {
                let _ = tx.send(Inbound::Listening(listener));
            }
        }
        ServerMsg::Accepted { listener, conn, src, src_port } => {
            let (tx, rx) = mpsc::channel();
            router.conns.insert(conn, tx);
            if let Some(ltx) = router.listeners.get(&listener) {
                let _ = ltx.send(Incoming { conn, src, src_port, rx });
            }
        }
        ServerMsg::Data { conn, bytes } => {
            if let Some(tx) = router.conns.get(&conn) {
                let _ = tx.send(Inbound::Data(bytes));
            }
        }
        ServerMsg::Closed { conn, reason } => {
            if let Some(tx) = router.conns.get(&conn) {
                let _ = tx.send(Inbound::Closed(reason));
            }
        }
        ServerMsg::Error { cookie, message } => {
            router.pending_udp.remove(&cookie);
            if let Some(tx) = router.pending.remove(&cookie) {
                let _ = tx.send(Inbound::Error(message));
            }
        }
        ServerMsg::Ack { cookie, n } => {
            if let Some(tx) = router.pending.remove(&cookie) {
                let _ = tx.send(Inbound::Ack(n));
            }
        }
        ServerMsg::UdpBound { cookie, bind, port } => {
            if let Some(tx) = router.pending_udp.remove(&cookie) {
                router.udp.insert(bind, tx);
            }
            if let Some(tx) = router.pending.remove(&cookie) {
                let _ = tx.send(Inbound::UdpBound { id: bind, port });
            }
        }
        ServerMsg::UdpDatagram { bind, src, src_port, bytes } => {
            if let Some(tx) = router.udp.get(&bind) {
                let _ = tx.send(UdpNote::Datagram { src, src_port, data: bytes });
            }
        }
        ServerMsg::UdpError { bind, message } => {
            if let Some(tx) = router.udp.get(&bind) {
                let _ = tx.send(UdpNote::Error(message));
            }
        }
        ServerMsg::IcmpReply { cookie, src, rtt_ms, payload } => {
            if let Some(tx) = router.pending.remove(&cookie) {
                let _ = tx.send(Inbound::Icmp(IcmpAnswer { src, rtt_ms, payload }));
            }
        }
    }
}
