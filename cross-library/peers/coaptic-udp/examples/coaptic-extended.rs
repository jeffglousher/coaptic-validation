//! RFC 8974 unprotected loopback adapter with fixed 32-byte token storage.
//! Each GET retains an App call and uses the configured length. This tests
//! trial-and-error on UDP, without stateless operation or a support cache.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use coaptic::message::extended;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Endpoint, Request, Response};

// Match Constrained capacities except for the explicit token storage bound.
// This profile changes metadata sizes. Body pools are disabled for /test.
type LongToken = extended::Token<32>;
coaptic::memory_profile! {
    Wide {
        token: LongToken,
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (1, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

const SCRATCH: usize = Wide::RX_DATAGRAM_BYTES + 1;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "version" => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
                .expect("Coaptic version");
            println!("{version}");
            ExitCode::SUCCESS
        }
        [cmd] if cmd == "benchmark-serve" => serve(),
        [cmd, addr, path, length] if cmd == "benchmark-get" && path == "test" => {
            if let (Ok(peer), Ok(n @ (8 | 9 | 12 | 13 | 32))) =
                (addr.parse::<SocketAddrV4>(), length.parse::<usize>())
            {
                if *peer.ip() == Ipv4Addr::LOCALHOST && peer.port() != 0 {
                    return fetch(Endpoint::v4(peer.ip().octets(), peer.port()), n);
                }
            }
            ExitCode::from(2)
        }
        _ => {
            eprintln!("usage: coaptic-extended version | benchmark-serve | benchmark-get 127.0.0.1:PORT test LENGTH");
            ExitCode::from(2)
        }
    }
}

fn test(_: Request<'_, LongToken>) -> Response<'static, LongToken> {
    Response::content(b"qualification")
}

fn loopback() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    socket
}

fn serve() -> ExitCode {
    let socket = loopback();
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; SCRATCH]).expect("UDP");
    let mut app = App::profile::<Wide>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("test", get(test))
        .bind(io)
        .expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    while clock.elapsed() < Duration::from_secs(120) {
        app.poll(clock.elapsed().as_millis() as u64)
            .expect("server poll");
        thread::sleep(Duration::from_millis(1));
    }
    ExitCode::SUCCESS
}

fn fetch(endpoint: Endpoint, length: usize) -> ExitCode {
    let io = UdpSocketIo::new(loopback(), [0; SCRATCH]).expect("UDP");
    let mut app = App::profile::<Wide>()
        .block_wise::<false>()
        .token_length(length)
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(io)
        .expect("client bind");
    let clock = Instant::now();
    let call = app.get("test").to(endpoint).send(0).expect("start GET");
    while clock.elapsed() < Duration::from_secs(7) {
        app.poll(clock.elapsed().as_millis() as u64)
            .expect("client poll");
        if let Some(result) = app.take_response(call) {
            let reply = match result {
                Ok(reply) => reply,
                Err(error) => {
                    println!("ERROR {error:?}");
                    return ExitCode::from(4);
                }
            };
            print!("RESULT {} ", reply.code().as_raw());
            for byte in reply.payload() {
                print!("{byte:02x}");
            }
            println!();
            return ExitCode::SUCCESS;
        }
        thread::sleep(Duration::from_millis(1));
    }
    eprintln!("timeout waiting for GET response");
    ExitCode::from(3)
}
