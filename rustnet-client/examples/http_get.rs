use std::env;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

use rustnet_client::RustNet;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(text) = args.next() else {
        eprintln!("usage: http_get <ipv4> [path]");
        return ExitCode::from(2);
    };
    let ip: Ipv4Addr = match text.parse() {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("expected an IPv4 address, got {text}");
            return ExitCode::from(2);
        }
    };
    let path = args.next().unwrap_or_else(|| "/".to_string());
    let net = match RustNet::connect_default() {
        Ok(net) => net,
        Err(err) => {
            eprintln!("could not reach the rustnet daemon: {err}");
            return ExitCode::from(1);
        }
    };
    let mut tcp = match net.tcp_connect(SocketAddrV4::new(ip, 80)) {
        Ok(tcp) => tcp,
        Err(err) => {
            eprintln!("tcp connect {ip}:80 failed: {err}");
            return ExitCode::from(1);
        }
    };
    let request = format!("GET {path} HTTP/1.0\r\nHost: {ip}\r\n\r\n");
    if let Err(err) = tcp.send(request.as_bytes()) {
        eprintln!("send failed: {err}");
        return ExitCode::from(1);
    }
    let mut buf = [0u8; 4096];
    let mut stdout = io::stdout().lock();
    loop {
        match tcp.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(err) => {
                eprintln!("recv failed: {err}");
                return ExitCode::from(1);
            }
        }
    }
    let _ = stdout.write_all(b"\n");
    ExitCode::SUCCESS
}
