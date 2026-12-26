//! One fixed Coaptic UDP App, measuring refusal and recovery of live client Calls.
#![forbid(unsafe_code)]

#[path = "../../../../coaptic-benchmark-source/examples/support/udp_wait.rs"]
mod udp_wait;

use std::io::{self, BufRead, Read, Write};
use std::net::UdpSocket;
use std::time::Instant;

use coaptic::app::AppUsage;
use coaptic::profiles::Constrained;
use coaptic::storage::{DatagramIoError, MemoryProfile, Metrics, UdpSocketIo};
use coaptic::{App, Endpoint, Error, Response};

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|s| s.strip_prefix("version = \"")?.strip_suffix('"'))
                .ok_or_else(|| io::Error::other("missing version"))?;
            println!("{version} {}", Constrained::RX_DATAGRAM_BYTES);
            Ok(())
        }
        (Some("read"), Some(port), None) => {
            let port = port
                .parse::<std::num::NonZeroU16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            run(Endpoint::v4([127, 0, 0, 1], port.get()))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: coaptic-limit version | read PORT",
        )),
    }
}

fn state(out: &mut impl Write, label: &str, n: u8, m: Metrics, u: AppUsage) -> io::Result<()> {
    writeln!(
        out,
        "{label} {n} {} {} {} {} {} {} {} {}",
        m.rx_error,
        m.rx_accepted,
        m.tx_ok,
        u.client_requests.occupied,
        u.client_replies.occupied,
        u.completed_replies,
        u.storage.rx_datagram.occupied,
        u.storage.tx_datagram.occupied
    )?;
    out.flush()
}

fn receipt(out: &mut impl Write, n: u8, peer: Endpoint, reply: Response<'_>) -> io::Result<()> {
    if reply.peer() != Some(peer) {
        return Err(io::Error::other("wrong peer"));
    }
    let mid = reply
        .message_id()
        .ok_or_else(|| io::Error::other("missing MID"))?;
    let token = reply
        .token()
        .ok_or_else(|| io::Error::other("missing token"))?;
    write!(out, "RESULT {n} {} {} ", reply.code().as_raw(), mid.get())?;
    for byte in token.as_bytes() {
        write!(out, "{byte:02x}")?;
    }
    writeln!(
        out,
        " {} {} {}",
        reply.payload().len(),
        reply.payload_src_len(),
        reply.payload_truncated()
    )?;
    // Keep each receipt inside the common stdout reader's 2048-byte bound.
    for (i, part) in reply.payload().chunks(768).enumerate() {
        write!(out, "BODY {n} {i} ")?;
        for byte in part {
            write!(out, "{byte:02x}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn run(peer: Endpoint) -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let transport = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1])?;
    let mut app = App::profile::<Constrained>()
        .routes::<0>()
        .deferred::<0>()
        .client_calls::<1>()
        .block_wise::<false>()
        .full_responses()
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(transport)
        .map_err(|e| io::Error::other(format!("bind: {e:?}")))?;
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let clock = Instant::now();
    let elapsed = || clock.elapsed().as_millis() as u64;
    writeln!(out, "READY")?;
    out.flush()?;
    for n in 1u8..=8 {
        let mut line = String::new();
        if (&mut input).take(10).read_line(&mut line)? == 0 || line == "STOP\n" {
            return Ok(());
        }
        if n > 7 || line != format!("GET {n}\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected GET N or STOP",
            ));
        }
        let now = elapsed();
        let deadline = now + 4000;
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
            let refused = match app.poll(now) {
                Ok(()) => false,
                Err(Error::Io(DatagramIoError::Io(e)))
                    if e.kind() == io::ErrorKind::InvalidData =>
                {
                    true
                }
                Err(e) => return Err(io::Error::other(format!("poll: {e:?}"))),
            };
            let outcome = app
                .take_response_with(call, |reply| receipt(&mut out, n, peer, reply))
                .map_err(|e| io::Error::other(format!("collect: {e:?}")))?;
            if let Some(result) = outcome {
                result.map_err(|e| io::Error::other(format!("GET: {e:?}")))??;
                state(&mut out, "IDLE", n, app.metrics(), app.resource_usage())?;
                break;
            }
            if refused {
                // No completed response was available. Keep polling the same Call.
                state(
                    &mut out,
                    "INVALID_DATA",
                    n,
                    app.metrics(),
                    app.resource_usage(),
                )?;
            }
            let due = app.next_poll_at(now).unwrap_or(deadline).min(deadline);
            udp_wait::wait([app.transport().socket()], clock, Some(due))?;
        }
    }
    Ok(())
}
