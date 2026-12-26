//! Serial unprotected GETs on one constrained App. App owns tokens, MIDs and retries.
#![forbid(unsafe_code)]

#[path = "../../../../coaptic-benchmark-source/examples/support/udp_wait.rs"]
mod udp_wait;

use std::io::{self, BufRead, Read, Write};
use std::net::UdpSocket;
use std::time::Instant;

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{App, Endpoint};

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
                .expect("Coaptic version");
            println!("{version}");
            io::stdout().flush()
        }
        (Some("read"), Some(port), None) => {
            let port = port
                .parse::<std::num::NonZeroU16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            read(Endpoint::v4([127, 0, 0, 1], port.get()))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: coaptic-soak version | read PORT",
        )),
    }
}

fn command(input: &mut impl BufRead, sequence: u32) -> io::Result<bool> {
    // The longest command is GET 4096 plus CRLF. Bound input even if the driver fails.
    let mut line = String::new();
    if input.take(10).read_line(&mut line)? == 0 {
        return Ok(false);
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected sequential GET N or STOP",
        )
    };
    let line = line.strip_suffix('\n').ok_or_else(invalid)?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line == "STOP" {
        return Ok(false);
    }
    if sequence > 4096 || line != format!("GET {sequence}") {
        return Err(invalid());
    }
    Ok(true)
}

fn receipt(out: &mut impl Write, sequence: u32, code: u8, payload: &[u8]) -> io::Result<()> {
    write!(out, "RESULT {sequence} {code} ")?;
    for byte in payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)?;
    out.flush()
}

fn read(peer: Endpoint) -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let transport = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1])?;
    let mut app = App::profile::<Constrained>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(transport)
        .map_err(|e| io::Error::other(format!("bind: {e:?}")))?;
    let start = Instant::now();
    let elapsed = || start.elapsed().as_millis() as u64;
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    writeln!(out, "READY")?;
    out.flush()?;
    let mut sequence = 1;
    while command(&mut input, sequence)? {
        let now = elapsed();
        let deadline = now + 8000;
        let call = app
            .get("test")
            .to(peer)
            .send(now)
            .map_err(|e| io::Error::other(format!("send: {e:?}")))?;
        loop {
            let now = elapsed();
            if now >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "GET deadline"));
            }
            app.poll(now)
                .map_err(|e| io::Error::other(format!("poll: {e:?}")))?;
            if let Some(result) = app.take_response(call) {
                let reply = result.map_err(|e| io::Error::other(format!("GET: {e:?}")))?;
                receipt(&mut out, sequence, reply.code().as_raw(), reply.payload())?;
                break;
            }
            let due = app.next_poll_at(now).unwrap_or(deadline).min(deadline);
            udp_wait::wait([app.transport().socket()], start, Some(due))?;
        }
        sequence += 1;
    }
    Ok(())
}
