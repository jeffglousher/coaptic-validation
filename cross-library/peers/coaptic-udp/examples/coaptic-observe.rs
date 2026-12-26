//! Unprotected loopback Observe counter. Coaptic owns all Observe state.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::UdpSocket;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Request, Response};

static VALUE: AtomicU32 = AtomicU32::new(0);

fn snapshot() -> Response<'static> {
    let mut bytes = [0; 10];
    let mut tail = &mut bytes[..];
    if write!(&mut tail, "{}", VALUE.load(Ordering::Relaxed)).is_err() {
        return Response::service_unavailable();
    }
    let len = 10 - tail.len();
    Response::content_copy(&bytes[..len])
}

fn count(_: Request<'_>) -> Response<'static> {
    snapshot().observe(0)
}

fn increment(_: Request<'_>) -> Response<'static> {
    VALUE.fetch_add(1, Ordering::Relaxed);
    Response::changed()
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("version"), None) => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
                .expect("Coaptic version");
            println!("{version}");
            ExitCode::SUCCESS
        }
        (Some("serve"), None) => serve(),
        _ => {
            eprintln!("usage: coaptic-observe version | serve");
            ExitCode::from(2)
        }
    }
}

fn serve() -> ExitCode {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<Constrained>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("counter", get(count).post(increment).observe(snapshot))
        .bind(io)
        .expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    let mut signalled = VALUE.load(Ordering::Relaxed);
    while clock.elapsed() < Duration::from_secs(120) {
        app.poll(clock.elapsed().as_millis() as u64)
            .expect("server poll");
        let value = VALUE.load(Ordering::Relaxed);
        if value != signalled {
            signalled = value;
            // The built-in source polls the current representation on its own schedule.
            app.signal(&["counter"]);
        }
        thread::sleep(Duration::from_millis(1));
    }
    ExitCode::SUCCESS
}
