//! Loopback Q-Block1 sink. Only the App assembles the request.
#![forbid(unsafe_code)]

use coaptic::profiles::{Constrained, WithRxBody};
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Request, Response};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

static CALLS: AtomicU8 = AtomicU8::new(0);

fn state(_: Request<'_>) -> Response<'static> {
    Response::content_copy(&[CALLS.load(Relaxed)])
}

fn store(request: Request<'_>) -> Response<'static> {
    let body = request.body().unwrap_or(request.payload());
    let mut log = OpenOptions::new()
        .append(true)
        .open("calls.bin")
        .expect("call log");
    assert!(body.len() <= 16384 && CALLS.load(Relaxed) < 32);
    log.write_all(&(body.len() as u32).to_be_bytes())
        .expect("length");
    log.write_all(body).expect("body");
    log.flush().expect("commit");
    CALLS.fetch_add(1, Relaxed);
    Response::changed()
}

fn main() {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("private UDP");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<WithRxBody<Constrained, 1, 16384>>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("path", get(state).put(store))
        .bind(io)
        .expect("bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(165) {
        app.poll(start.elapsed().as_millis() as u64).expect("poll");
        std::thread::sleep(Duration::from_millis(1));
    }
}
