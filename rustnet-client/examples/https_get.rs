use std::env;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;

use rustnet_client::RustNet;

fn choose_ip(net: &RustNet, text: &str) -> io::Result<IpAddr> {
    if let Ok(ip) = text.parse() {
        return Ok(ip);
    }
    let addrs = net.resolve(text)?;
    if let Some(ip) = addrs.iter().copied().find(IpAddr::is_ipv4) {
        return Ok(ip);
    }
    addrs
        .into_iter()
        .find(IpAddr::is_ipv6)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dns lookup returned no address"))
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(text) = args.next() else {
        eprintln!("usage: https_get <name-or-address> [path]");
        return ExitCode::from(2);
    };
    let path = args.next().unwrap_or_else(|| "/".to_string());
    let net = match RustNet::connect_default() {
        Ok(net) => net,
        Err(err) => {
            eprintln!("could not reach the rustnet daemon: {err}");
            return ExitCode::from(1);
        }
    };
    let ip = match choose_ip(&net, &text) {
        Ok(ip) => ip,
        Err(err) => {
            eprintln!("{text}: {err}");
            return ExitCode::from(2);
        }
    };
    let mut tcp = match net.connect_tls(SocketAddr::new(ip, 443), &text) {
        Ok(tcp) => tcp,
        Err(err) => {
            eprintln!("tls connect {text}:443 failed: {err}");
            return ExitCode::from(1);
        }
    };
    let request = format!("GET {path} HTTP/1.0\r\nHost: {text}\r\n\r\n");
    if let Err(err) = tcp.write_all(request.as_bytes()) {
        eprintln!("send failed: {err}");
        return ExitCode::from(1);
    }
    let mut buf = [0u8; 4096];
    let mut stdout = io::stdout().lock();
    loop {
        match tcp.read(&mut buf) {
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
