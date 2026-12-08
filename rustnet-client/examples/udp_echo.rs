use std::env;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;
use std::time::Duration;

use rustnet_client::RustNet;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: udp_echo <ipv4> <port> <message>");
        return ExitCode::from(2);
    }
    let ip: Ipv4Addr = match args[0].parse() {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("expected an IPv4 address, got {}", args[0]);
            return ExitCode::from(2);
        }
    };
    let port: u16 = match args[1].parse() {
        Ok(port) => port,
        Err(_) => {
            eprintln!("expected a UDP port, got {}", args[1]);
            return ExitCode::from(2);
        }
    };
    let message = args[2..].join(" ");
    let net = match RustNet::connect_default() {
        Ok(net) => net,
        Err(err) => {
            eprintln!("could not reach the rustnet daemon: {err}");
            return ExitCode::from(1);
        }
    };
    let socket = match net.udp_bind(0) {
        Ok(socket) => socket,
        Err(err) => {
            eprintln!("udp bind failed: {err}");
            return ExitCode::from(1);
        }
    };
    let dest = SocketAddrV4::new(ip, port);
    if let Err(err) = socket.send_to(message.as_bytes(), dest) {
        eprintln!("udp send failed: {err}");
        return ExitCode::from(1);
    }
    match socket.recv_from_timeout(Duration::from_secs(3)) {
        Ok((data, src)) => {
            println!("from {src}: {}", String::from_utf8_lossy(&data));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("no udp reply from {dest}: {err}");
            ExitCode::from(1)
        }
    }
}
