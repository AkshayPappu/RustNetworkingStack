use std::env;
use std::net::Ipv4Addr;
use std::process::ExitCode;

use rustnet_client::RustNet;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(text) = args.next() else {
        eprintln!("usage: ping <ipv4>");
        return ExitCode::from(2);
    };
    let ip: Ipv4Addr = match text.parse() {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("expected an IPv4 address, got {text}");
            return ExitCode::from(2);
        }
    };
    let net = match RustNet::connect_default() {
        Ok(net) => net,
        Err(err) => {
            eprintln!("could not reach the rustnet daemon on \\\\.\\pipe\\rustnet: {err}");
            return ExitCode::from(1);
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
