use std::env;
use std::io;
use std::net::IpAddr;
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
        eprintln!("usage: ping <ipv4-or-ipv6-or-name>");
        return ExitCode::from(2);
    };
    let net = match RustNet::connect_default() {
        Ok(net) => net,
        Err(err) => {
            eprintln!("could not reach the rustnet daemon on \\\\.\\pipe\\rustnet: {err}");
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
    match net.ping(ip, b"rustnet") {
        Ok(reply) => {
            println!(
                "reply from {} time={}ms payload={} bytes",
                reply.src,
                reply.rtt_ms,
                reply.payload.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ping {ip} failed: {err}");
            ExitCode::from(1)
        }
    }
}
